//! Cell geometry and policy rows shared by the editor and review surfaces.
use super::*;

pub(super) const GUTTER: u16 = 2;

pub(super) fn draft_width(columns: u16) -> usize {
    usize::from(columns.saturating_sub(GUTTER))
}

pub(super) fn completion_start(popup: &CompletionPopup, inner: Rect) -> usize {
    popup
        .selected
        .saturating_sub(usize::from(inner.height.saturating_sub(1)))
}

pub(super) struct Regions {
    pub header: Rect,
    pub transcript: Rect,
    pub composer: Rect,
    pub hint: Rect,
    pub completion: Rect,
}

impl Regions {
    pub fn measure(
        area: Rect,
        draft: &len_core::RenderedComposer,
        popup: Option<&CompletionPopup>,
    ) -> Self {
        let max_rows = match area.height {
            0..=6 => 1,
            7..=14 => 2,
            _ => 6,
        };
        let rows = draft.visual_lines.len().clamp(1, max_rows) as u16;
        let [header, transcript, composer, hint] = Layout::vertical([
            Constraint::Length(if area.height >= 9 { 3 } else { 1 }),
            Constraint::Min(0),
            Constraint::Length(rows + 2),
            Constraint::Length(1),
        ])
        .areas(area);
        let completion = if let Some(p) = popup
            && transcript.height >= 3
            && transcript.width >= 12
        {
            let h = (p.items.len().clamp(1, 8) as u16 + 2).min(transcript.height);
            Rect::new(
                transcript.x,
                transcript.bottom() - h,
                transcript.width.min(72),
                h,
            )
        } else {
            Rect::ZERO
        };
        Self {
            header,
            transcript,
            composer,
            hint,
            completion,
        }
    }
}

impl TuiApp {
    pub(super) fn render_masthead(&self, frame: &mut Frame, area: Rect) {
        let s = &self.status;
        let t = &self.theme;
        let short = area.height == 1;
        let mode = match s.execution_mode {
            ExecutionMode::ReadOnly => t.mode_readonly,
            ExecutionMode::Ask => t.mode_ask,
            ExecutionMode::Auto => t.mode_auto,
            ExecutionMode::Shadow => t.mode_shadow,
        };
        let (sandbox, style) = match s.actor_sandbox_mode {
            ActorSandboxMode::Host => ("HOST", t.danger_badge),
            ActorSandboxMode::System => ("SYSTEM", t.danger_badge),
            ActorSandboxMode::Networked => (if short { "Net" } else { "networked" }, t.notice),
            ActorSandboxMode::Confined => {
                (if short { "Box" } else { "confined" }, t.assistant_body)
            }
        };
        let (state, badge) = match s.workspace_state {
            WorkspaceState::Governed => ("Gov", t.badge_governed),
            WorkspaceState::Unmanaged => ("Free", t.badge_unmanaged),
            WorkspaceState::GovernedUninitialized => ("Init!", t.badge_diverged),
            WorkspaceState::LiveDiverged => ("Drift", t.badge_diverged),
        };
        let mut top = if short {
            vec![
                Span::styled(
                    if s.execution_mode == ExecutionMode::ReadOnly {
                        "RO"
                    } else {
                        s.execution_mode.as_str()
                    },
                    mode,
                ),
                Span::styled(format!(" {sandbox}"), style),
            ]
        } else {
            vec![
                Span::styled(" len ", t.header_title),
                Span::styled(format!("[{}]", s.execution_mode.as_str()), mode),
                Span::styled(format!(" [{sandbox}]"), style),
            ]
        };
        if s.amend_mode {
            top.push(Span::styled(
                if short { " AMEND" } else { " [AMEND]" },
                t.badge_amend,
            ));
        }
        let label = if short {
            state
        } else if area.width < 60 {
            match s.workspace_state {
                WorkspaceState::GovernedUninitialized => "Gov(uninit)",
                other => other.as_str(),
            }
        } else {
            match s.workspace_state {
                WorkspaceState::Governed => "Governed",
                WorkspaceState::Unmanaged => "Unmanaged",
                WorkspaceState::GovernedUninitialized => "GovernedUninitialized",
                WorkspaceState::LiveDiverged => "LiveDiverged",
            }
        };
        let mut policy = vec![Span::styled(format!(" {label}"), badge)];
        if let Some(sh) = &s.active_shadow
            && sh.changed_files > 0
        {
            policy.push(Span::styled(
                format!(" W′ {}", sh.changed_files),
                t.badge_shadow,
            ));
        }
        if s.session_commands_approved {
            policy.push(Span::styled(
                if short { " Cmd:S" } else { " Cmd:session" },
                t.notice,
            ));
        }
        if s.session_edits_approved {
            policy.push(Span::styled(
                if short { " Edit:S" } else { " Edit:session" },
                t.notice,
            ));
        }
        if short {
            top.extend(policy);
            frame.render_widget(Paragraph::new(Line::from(top)).style(t.header_bg), area);
            return;
        }
        let width = usize::from(area.width);
        if width >= 60 {
            let name = s
                .workspace_root
                .file_name()
                .unwrap_or(s.workspace_root.as_os_str());
            let name = sanitize_visible_single_line(&name.to_string_lossy());
            let space = width.saturating_sub(top.iter().map(Span::width).sum::<usize>() + 5);
            top.push(Span::styled(
                format!("  {}", transcript::truncate_cols(&name, space / 2)),
                t.header_meta,
            ));
            if s.server_online {
                let model = sanitize_visible_single_line(s.model.as_deref().unwrap_or("auto"));
                top.push(Span::styled(
                    format!(" · {}", transcript::truncate_cols(&model, space / 2)),
                    t.badge_online,
                ));
            }
        }
        let phase = match s.phase {
            EnginePhase::Idle if s.amend_committing => "committing /amend".into(),
            EnginePhase::Idle => "idle".into(),
            EnginePhase::Streaming { round, .. } => format!("streaming r{round}"),
            EnginePhase::ExecutingTools { round, .. } => format!("tools r{round}"),
            EnginePhase::AwaitingGovernance { .. } => "awaiting governance".into(),
            EnginePhase::Compacting { .. } => "compacting".into(),
            EnginePhase::Cancelling { .. } => "cancelling".into(),
        };
        let mut extras = vec![format!(
            " {} {phase}",
            if self.is_busy() {
                SPINNER_FRAMES[self.spinner_tick % SPINNER_FRAMES.len()]
            } else {
                "·"
            }
        )];
        if let Some(e) = s.energy {
            extras.push(format!(" E={e}"));
        }
        if let Some(timing) = &self.last_timings {
            if let Some(rate) = timing.predicted_per_second {
                extras.push(format!(" · {rate:.1} tok/s"));
            }
            if let Some(n) = timing.cache_n {
                extras.push(format!(" · cache_n {n}"));
            }
        }
        if self.last_wall_ms > 0 {
            extras.push(format!(" · {}ms", self.last_wall_ms));
        }
        let mut used = policy.iter().map(Span::width).sum::<usize>();
        for extra in extras {
            let span = Span::styled(extra, t.header_meta);
            if used + span.width() <= width {
                used += span.width();
                policy.push(span);
            }
        }
        let detail = if s.server_online {
            let mut ctx = if s.effective_budget == 0 {
                " ctx unavailable".to_string()
            } else {
                format!(
                    " ctx est. {}/{}",
                    s.estimated_prompt_tokens, s.effective_budget
                )
            };
            let sid = format!(
                " · session {}",
                short_sanitized_session_id(&s.session_id, 8)
            );
            if Line::raw(format!("{ctx}{sid}")).width() <= width {
                ctx.push_str(&sid);
            }
            Span::styled(ctx, t.header_meta)
        } else {
            let action = if self.is_busy() {
                " /reconnect"
            } else {
                " /reconnect Ctrl+R"
            };
            let cause = match self.server_error.as_deref() {
                Some(msg) if msg.starts_with("provider transport error") => "unreachable",
                Some(msg) if msg.contains("connection refused") => "refused",
                Some(msg) if !msg.is_empty() => msg,
                _ => "no server",
            };
            Span::styled(
                format!(
                    " Offline: {}{action}",
                    transcript::truncate_cols(cause, width.saturating_sub(10 + action.len()))
                ),
                t.badge_offline,
            )
        };
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(top),
                Line::from(policy),
                Line::from(detail),
            ])
            .style(t.header_bg),
            area,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::make_app;
    use super::*;
    use len_core::{OpId, ShadowId};
    use ratatui::backend::TestBackend;

    #[test]
    fn policy_recovery_and_context_survive_resize_and_grant_changes() {
        let mut app = make_app(false);
        app.status.amend_mode = true;
        app.status.session_commands_approved = true;
        app.status.actor_sandbox_mode = ActorSandboxMode::Host;
        app.status.active_shadow = Some(crate::workspace::ShadowStatus {
            shadow_id: ShadowId::new(4),
            changed_files: 27,
            amend_mode: true,
        });
        app.handle_ui_event(UiEvent::ServerProbeResult {
            online: false,
            report: None,
            error: Some("connection refused\x1b[31m\u{202e}detail".into()),
            status: app.status.clone(),
        });
        let error = app.server_error.as_ref().unwrap();
        assert!(error.ends_with("detail") && !error.contains(['\x1b', '\u{202e}']));
        app.composer.set_text("ქართული");
        for state in [
            WorkspaceState::Governed,
            WorkspaceState::GovernedUninitialized,
            WorkspaceState::LiveDiverged,
            WorkspaceState::Unmanaged,
        ] {
            app.status.workspace_state = state;
            for (w, h, min) in [
                (39, 10, 3),
                (40, 12, 4),
                (59, 13, 4),
                (60, 12, 4),
                (80, 24, 15),
                (120, 35, 25),
            ] {
                let screen = render_app_to_string(&mut app, w, h);
                assert!(app.last_transcript_area.height >= min);
                for expected in [
                    "[HOST]",
                    "AMEND",
                    "W′ 27",
                    "Cmd:session",
                    "Offline: refused /reconnect Ctrl+R",
                    "> ქართული",
                ] {
                    assert!(screen.contains(expected), "{expected} missing: {screen}");
                }
                assert_eq!(screen.matches("Offline").count(), 1);
            }
        }
        assert_eq!(
            app.handle_key(
                KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL),
                (40, 12)
            ),
            vec![TuiAction::SendCommand(UiCommand::ProbeServer)]
        );
        let mut status = app.status.clone();
        status.session_commands_approved = false;
        status.server_online = true;
        status.effective_budget = 0;
        app.handle_ui_event(UiEvent::ServerProbeResult {
            online: true,
            report: None,
            error: None,
            status,
        });
        let screen = render_app_to_string(&mut app, 40, 12);
        assert!(
            screen.contains("ctx unavailable")
                && !screen.contains("Cmd:session")
                && !screen.contains("/reconnect")
        );
        assert_eq!(app.composer.text(), "ქართული");
        app.status.effective_budget = 100;
        assert!(render_app_to_string(&mut app, 40, 12).contains("ctx est."));
    }

    #[test]
    fn horizontal_rules_frame_prompt_above_footer() {
        let mut app = make_app(true);
        for (w, h) in [(10, 5), (40, 6), (40, 12), (80, 24)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            for draft in ["", "one\ntwo"] {
                app.composer.set_text(draft);
                term.draw(|f| app.render(f)).unwrap();
                let buf = term.backend().buffer();
                let top = app.composer_area.y;
                for x in 0..w {
                    assert_eq!(buf[(x, top)].symbol(), "─");
                    assert_eq!(buf[(x, h - 2)], buf[(x, top)]);
                }
                assert_eq!(buf[(0, top + 1)].symbol(), ">");
                assert_ne!(buf[(w - 1, top + 1)].symbol(), "│");
                assert_eq!(buf[(1, h - 1)].symbol(), "E");
                assert_eq!(term.get_cursor_position().unwrap().y, h - 3);
            }
        }
    }

    #[test]
    fn exact_width_keeps_caret_and_submitted_graphemes() {
        let mut app = make_app(true);
        for (w, h) in [
            (39, 9),
            (40, 10),
            (59, 12),
            (60, 13),
            (69, 12),
            (70, 13),
            (109, 24),
            (110, 35),
        ] {
            dispatch_term_event(&mut app, Event::Resize(w, h), (w, h));
            assert!(app.last_transcript_area.is_empty());
            let text = format!("ქართული\nგe\u{301}界👩‍💻{}", "x".repeat(usize::from(w) - 8));
            dispatch_term_event(&mut app, Event::Paste(text.clone()), (w, h));
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            for key in [None, Some(KeyCode::Up), Some(KeyCode::Down)] {
                if let Some(k) = key {
                    app.handle_key(k.into(), (w, h));
                }
                term.draw(|f| app.render(f)).unwrap();
                let cursor = term.get_cursor_position().unwrap();
                assert_eq!(cursor.x, 2);
                assert_eq!(cursor.y, h - 3 - u16::from(key == Some(KeyCode::Up)));
                if key == Some(KeyCode::Up) {
                    let buf = term.backend().buffer();
                    assert_eq!(buf[(3, cursor.y)].symbol(), "e\u{301}");
                    assert_eq!(buf[(6, cursor.y)].symbol(), "👩‍💻");
                }
            }
            assert_eq!(
                app.handle_key(KeyCode::Enter.into(), (w, h)),
                vec![TuiAction::SendCommand(UiCommand::SubmitPrompt {
                    prompt: text
                })]
            );
        }
    }

    #[test]
    fn paste_limit_and_completion_interruption_preserve_history() {
        let mut app = make_app(true);
        let size = (40, 12);
        let text = "x".repeat(128 * 1024);
        dispatch_term_event(&mut app, Event::Paste(text.clone()), size);
        dispatch_term_event(&mut app, Event::Paste(format!("{text}y")), size);
        assert_eq!(app.composer.text(), text);
        for ch in ['z', 'y', 'z'] {
            app.handle_key(
                KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL),
                size,
            );
            assert_eq!(app.composer.is_empty(), ch == 'z');
        }
        app.handle_paste("/");
        render_app_to_string(&mut app, 40, 12);
        let popup = app.completion_area;
        app.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: popup.x + 2,
                row: popup.y + 2,
                modifiers: KeyModifiers::NONE,
            },
            size,
        );
        let selected = app.completion.as_ref().unwrap().selected;
        assert_eq!(selected, 1);
        assert_eq!(app.composer.text(), "/");
        assert!(render_app_to_string(&mut app, 40, 12).contains("> /"));
        app.handle_ui_event(UiEvent::CommandApprovalRequested(
            crate::engine::CommandApprovalRequest {
                op_id: OpId::new(9),
                call_id: "call".into(),
                command: "pwd".into(),
                cwd: None,
                timeout_secs: None,
                actor_sandbox_mode: ActorSandboxMode::Confined,
                raw_arguments: "{}".into(),
                change: None,
            },
        ));
        render_app_to_string(&mut app, 40, 12);
        assert!(matches!(
            app.handle_key(KeyCode::Esc.into(), size).as_slice(),
            [TuiAction::SendCommand(UiCommand::CommandApprovalDecision {
                approved: false,
                ..
            })]
        ));
        assert_eq!(app.completion.as_ref().unwrap().selected, selected);
        app.handle_key(KeyCode::Esc.into(), size);
        assert_eq!(app.composer.text(), "/");
        app.composer.clear();
        let actions = app.handle_paste("შეამოწმე @src");
        let [TuiAction::ScanAtFiles { seq, .. }] = actions.as_slice() else {
            panic!()
        };
        app.apply_at_scan_results(*seq, "src", vec!["src/main.rs".into()]);
        render_app_to_string(&mut app, 59, 13);
        assert_eq!(app.composer.text(), "შეამოწმე @src");
        app.handle_key(KeyCode::Tab.into(), (59, 13));
        assert_eq!(app.composer.text(), "შეამოწმე @src/main.rs ");
    }
}
