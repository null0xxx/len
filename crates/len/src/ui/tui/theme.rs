//! Adaptive terminal theme honoring `NO_COLOR`, color depth, OSC 11, `COLORFGBG`, and `ui.theme`.

use ratatui::style::{Color, Modifier, Style};

use super::terminal::TerminalBackground;

/// Detected terminal color capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorDepth {
    None,
    Ansi16,
    Ansi256,
    TrueColor,
}

/// Active theme polarity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemePolarity {
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy)]
struct PaletteColor {
    rgb: (u8, u8, u8),
    idx256: u8,
    ansi16: Color,
}

impl PaletteColor {
    const fn new(rgb: (u8, u8, u8), idx256: u8, ansi16: Color) -> Self {
        Self {
            rgb,
            idx256,
            ansi16,
        }
    }

    const fn resolve(self, depth: ColorDepth) -> Option<Color> {
        match depth {
            ColorDepth::None => None,
            ColorDepth::Ansi16 => Some(self.ansi16),
            ColorDepth::Ansi256 => Some(Color::Indexed(self.idx256)),
            ColorDepth::TrueColor => Some(Color::Rgb(self.rgb.0, self.rgb.1, self.rgb.2)),
        }
    }
}

/// Cohesive semantic style palette across transcript, markdown, syntax, modals, and approval views.
#[derive(Debug, Clone)]
pub struct Theme {
    pub depth: ColorDepth,
    pub polarity: ThemePolarity,

    // Chrome & Masthead
    pub header_bg: Style,
    pub header_title: Style,
    pub header_meta: Style,
    pub footer_hint: Style,
    pub composer_border: Style,
    pub composer_focused: Style,
    pub composer_text: Style,

    // Badges & Modes
    pub badge_governed: Style,
    pub badge_unmanaged: Style,
    pub badge_diverged: Style,
    pub badge_shadow: Style,
    pub badge_amend: Style,
    pub badge_online: Style,
    pub badge_offline: Style,
    pub mode_readonly: Style,
    pub mode_shadow: Style,
    pub mode_ask: Style,
    pub mode_auto: Style,

    // Transcript & Conversation
    pub user_prefix: Style,
    pub user_body: Style,
    pub assistant_body: Style,
    pub reasoning_prefix: Style,
    pub reasoning_body: Style,
    pub tool_header: Style,
    pub tool_args: Style,
    pub tool_success: Style,
    pub tool_error: Style,
    pub tool_cancelled: Style,
    pub notice: Style,
    pub error: Style,
    pub muted: Style,
    pub selection: Style,

    // Markdown
    pub md_h1: Style,
    pub md_h2: Style,
    pub md_h3: Style,
    pub md_inline_code: Style,
    pub md_code_border: Style,
    pub md_code_copy_badge: Style,
    pub md_link: Style,
    pub md_blockquote_bar: Style,
    pub md_blockquote_text: Style,
    pub md_table_border: Style,
    pub md_table_header: Style,

    // Syntax Highlighting
    pub syn_keyword: Style,
    pub syn_type: Style,
    pub syn_string: Style,
    pub syn_number: Style,
    pub syn_comment: Style,
    pub syn_function: Style,
    pub syn_operator: Style,
    pub syn_attr: Style,

    // Diff & Approval Workspace
    pub diff_add: Style,
    pub diff_del: Style,
    pub diff_hunk: Style,
    pub diff_header: Style,
    pub diff_context: Style,
    pub law_badge: Style,
    pub protected_badge: Style,
    pub world_badge: Style,
    pub danger_badge: Style,
    pub modal_border: Style,
    pub modal_bg: Style,
    pub selected_row: Style,
}

impl Theme {
    /// Detect theme automatically from `ui.theme`, startup OSC 11 probe, and process environment.
    #[must_use]
    pub fn from_env(ui_theme: Option<&str>, probe_bg: Option<TerminalBackground>) -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let colorterm = std::env::var("COLORTERM").ok();
        let term = std::env::var("TERM").ok();
        let colorfgbg = std::env::var("COLORFGBG").ok();
        Self::resolve(
            ui_theme,
            probe_bg,
            no_color,
            colorterm.as_deref(),
            term.as_deref(),
            colorfgbg.as_deref(),
        )
    }

    /// Deterministic theme resolution from explicit environment/probe inputs.
    #[must_use]
    pub fn resolve(
        ui_theme: Option<&str>,
        probe_bg: Option<TerminalBackground>,
        no_color: bool,
        colorterm: Option<&str>,
        term: Option<&str>,
        colorfgbg: Option<&str>,
    ) -> Self {
        let depth = detect_color_depth(no_color, colorterm, term);
        let polarity = detect_polarity(ui_theme, probe_bg, colorfgbg);
        Self::build(depth, polarity)
    }

    /// Construct a theme for an explicit [`ColorDepth`] and [`ThemePolarity`].
    #[must_use]
    pub fn build(depth: ColorDepth, polarity: ThemePolarity) -> Self {
        let dark = polarity == ThemePolarity::Dark;

        let fg_primary = if dark {
            PaletteColor::new((230, 234, 240), 253, Color::White)
        } else {
            PaletteColor::new((30, 34, 42), 235, Color::Black)
        };
        let fg_muted = if dark {
            PaletteColor::new((136, 144, 160), 245, Color::DarkGray)
        } else {
            PaletteColor::new((100, 108, 124), 243, Color::DarkGray)
        };
        let header_surface = if dark {
            PaletteColor::new((28, 32, 42), 236, Color::Black)
        } else {
            PaletteColor::new((236, 239, 244), 254, Color::Gray)
        };
        let modal_surface = if dark {
            PaletteColor::new((22, 25, 34), 235, Color::Black)
        } else {
            PaletteColor::new((245, 247, 250), 255, Color::White)
        };
        let sel_bg = if dark {
            PaletteColor::new((48, 64, 92), 24, Color::Blue)
        } else {
            PaletteColor::new((204, 224, 245), 153, Color::LightBlue)
        };

        let accent = if dark {
            PaletteColor::new((116, 180, 255), 75, Color::LightBlue)
        } else {
            PaletteColor::new((24, 96, 192), 26, Color::Blue)
        };
        let cyan = if dark {
            PaletteColor::new((110, 220, 220), 80, Color::Cyan)
        } else {
            PaletteColor::new((0, 128, 140), 30, Color::Cyan)
        };
        let green = if dark {
            PaletteColor::new((120, 216, 144), 114, Color::Green)
        } else {
            PaletteColor::new((24, 128, 56), 28, Color::Green)
        };
        let yellow = if dark {
            PaletteColor::new((240, 196, 100), 221, Color::Yellow)
        } else {
            PaletteColor::new((168, 104, 0), 136, Color::Yellow)
        };
        let red = if dark {
            PaletteColor::new((244, 118, 124), 203, Color::LightRed)
        } else {
            PaletteColor::new((192, 32, 40), 160, Color::Red)
        };
        let magenta = if dark {
            PaletteColor::new((204, 148, 244), 177, Color::LightMagenta)
        } else {
            PaletteColor::new((136, 48, 176), 127, Color::Magenta)
        };
        let code_bg = if dark {
            PaletteColor::new((36, 40, 52), 237, Color::DarkGray)
        } else {
            PaletteColor::new((229, 233, 240), 253, Color::Gray)
        };

        let fg = |c: PaletteColor| -> Style {
            let mut s = Style::new();
            if let Some(col) = c.resolve(depth) {
                s = s.fg(col);
            }
            s
        };
        let bg = |c: PaletteColor| -> Style {
            let mut s = Style::new();
            if let Some(col) = c.resolve(depth) {
                s = s.bg(col);
            }
            s
        };
        let fg_bg = |f: PaletteColor, b: PaletteColor| -> Style {
            let mut s = fg(f);
            if let Some(col) = b.resolve(depth) {
                s = s.bg(col);
            }
            s
        };

        let selection_style = if depth == ColorDepth::None {
            Style::new().add_modifier(Modifier::REVERSED)
        } else {
            bg(sel_bg)
        };
        let selected_row_style = if depth == ColorDepth::None {
            Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            fg_bg(fg_primary, sel_bg).add_modifier(Modifier::BOLD)
        };

        Self {
            depth,
            polarity,
            header_bg: fg_bg(fg_primary, header_surface),
            header_title: fg_bg(accent, header_surface).add_modifier(Modifier::BOLD),
            header_meta: fg_bg(fg_muted, header_surface),
            footer_hint: fg(fg_muted).add_modifier(Modifier::DIM),
            composer_border: fg(fg_muted),
            composer_focused: fg(accent),
            composer_text: fg(fg_primary),

            badge_governed: fg_bg(green, header_surface).add_modifier(Modifier::BOLD),
            badge_unmanaged: fg_bg(cyan, header_surface),
            badge_diverged: fg_bg(red, header_surface).add_modifier(Modifier::BOLD),
            badge_shadow: fg_bg(yellow, header_surface).add_modifier(Modifier::BOLD),
            badge_amend: fg_bg(magenta, header_surface).add_modifier(Modifier::BOLD),
            badge_online: fg_bg(green, header_surface),
            badge_offline: fg_bg(red, header_surface).add_modifier(Modifier::BOLD),

            mode_readonly: fg_bg(fg_muted, header_surface).add_modifier(Modifier::BOLD),
            mode_shadow: fg_bg(cyan, header_surface).add_modifier(Modifier::BOLD),
            mode_ask: fg_bg(yellow, header_surface).add_modifier(Modifier::BOLD),
            mode_auto: fg_bg(green, header_surface).add_modifier(Modifier::BOLD),

            user_prefix: fg(accent).add_modifier(Modifier::BOLD),
            user_body: fg(fg_primary).add_modifier(Modifier::BOLD),
            assistant_body: fg(fg_primary),
            reasoning_prefix: fg(fg_muted).add_modifier(Modifier::ITALIC | Modifier::DIM),
            reasoning_body: fg(fg_muted).add_modifier(Modifier::ITALIC),
            tool_header: fg(cyan).add_modifier(Modifier::BOLD),
            tool_args: fg(fg_muted),
            tool_success: fg(green),
            tool_error: fg(red),
            tool_cancelled: fg(yellow),
            notice: fg(yellow),
            error: fg(red).add_modifier(Modifier::BOLD),
            muted: fg(fg_muted),
            selection: selection_style,

            md_h1: fg(accent).add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            md_h2: fg(accent).add_modifier(Modifier::BOLD),
            md_h3: fg(cyan).add_modifier(Modifier::BOLD),
            md_inline_code: fg_bg(yellow, code_bg),
            md_code_border: fg(fg_muted).add_modifier(Modifier::DIM),
            md_code_copy_badge: fg_bg(accent, code_bg).add_modifier(Modifier::BOLD),
            md_link: fg(accent).add_modifier(Modifier::UNDERLINED),
            md_blockquote_bar: fg(magenta),
            md_blockquote_text: fg(fg_muted).add_modifier(Modifier::ITALIC),
            md_table_border: fg(fg_muted),
            md_table_header: fg(fg_primary).add_modifier(Modifier::BOLD),

            syn_keyword: fg(magenta).add_modifier(Modifier::BOLD),
            syn_type: fg(yellow),
            syn_string: fg(green),
            syn_number: fg(cyan),
            syn_comment: fg(fg_muted).add_modifier(Modifier::ITALIC),
            syn_function: fg(accent),
            syn_operator: fg(fg_muted),
            syn_attr: fg(cyan).add_modifier(Modifier::DIM),

            diff_add: fg(green),
            diff_del: fg(red),
            diff_hunk: fg(cyan).add_modifier(Modifier::BOLD),
            diff_header: fg(accent).add_modifier(Modifier::BOLD),
            diff_context: fg(fg_primary),
            law_badge: fg(red).add_modifier(Modifier::BOLD),
            protected_badge: fg(yellow).add_modifier(Modifier::BOLD),
            world_badge: fg(green),
            danger_badge: if depth == ColorDepth::None {
                Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD)
            } else {
                fg_bg(PaletteColor::new((255, 255, 255), 231, Color::White), red)
                    .add_modifier(Modifier::BOLD)
            },
            modal_border: fg(accent).add_modifier(Modifier::BOLD),
            modal_bg: fg_bg(fg_primary, modal_surface),
            selected_row: selected_row_style,
        }
    }
}

fn detect_color_depth(no_color: bool, colorterm: Option<&str>, term: Option<&str>) -> ColorDepth {
    if no_color {
        return ColorDepth::None;
    }
    if let Some(t) = term
        && t.trim().eq_ignore_ascii_case("dumb")
    {
        return ColorDepth::None;
    }
    if let Some(ct) = colorterm {
        let low = ct.to_ascii_lowercase();
        if low.contains("truecolor") || low.contains("24bit") {
            return ColorDepth::TrueColor;
        }
    }
    if let Some(t) = term {
        let low = t.to_ascii_lowercase();
        if low.contains("256color") {
            return ColorDepth::Ansi256;
        }
    }
    ColorDepth::Ansi16
}

fn detect_polarity(
    ui_theme: Option<&str>,
    probe_bg: Option<TerminalBackground>,
    colorfgbg: Option<&str>,
) -> ThemePolarity {
    if let Some(cfg) = ui_theme {
        let trimmed = cfg.trim().to_ascii_lowercase();
        if trimmed == "dark" {
            return ThemePolarity::Dark;
        }
        if trimmed == "light" {
            return ThemePolarity::Light;
        }
    }
    if let Some(bg) = probe_bg {
        return match bg {
            TerminalBackground::Dark => ThemePolarity::Dark,
            TerminalBackground::Light => ThemePolarity::Light,
        };
    }
    if let Some(fgbg) = colorfgbg
        && let Some(bg_str) = fgbg.rsplit(';').next()
        && let Ok(bg_idx) = bg_str.trim().parse::<u8>()
    {
        if bg_idx == 7 || bg_idx == 15 {
            return ThemePolarity::Light;
        }
        if bg_idx <= 8 {
            return ThemePolarity::Dark;
        }
    }
    ThemePolarity::Dark
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_color_disables_fg_and_bg_colors_everywhere() {
        let theme = Theme::resolve(
            Some("auto"),
            Some(TerminalBackground::Dark),
            true,
            Some("truecolor"),
            Some("xterm-256color"),
            Some("15;0"),
        );
        assert_eq!(theme.depth, ColorDepth::None);
        assert_eq!(theme.user_prefix.fg, None);
        assert_eq!(theme.header_bg.bg, None);
        assert_eq!(theme.danger_badge.bg, None);
        assert!(theme.selection.add_modifier.contains(Modifier::REVERSED));
    }

    #[test]
    fn color_depth_and_polarity_honor_probe_colorfgbg_and_explicit_override() {
        let true_light = Theme::resolve(
            None,
            Some(TerminalBackground::Light),
            false,
            Some("truecolor"),
            Some("xterm-256color"),
            None,
        );
        assert_eq!(true_light.depth, ColorDepth::TrueColor);
        assert_eq!(true_light.polarity, ThemePolarity::Light);

        let override_dark = Theme::resolve(
            Some("dark"),
            Some(TerminalBackground::Light),
            false,
            None,
            Some("xterm-256color"),
            Some("0;15"),
        );
        assert_eq!(override_dark.depth, ColorDepth::Ansi256);
        assert_eq!(override_dark.polarity, ThemePolarity::Dark);

        let colorfgbg_light =
            Theme::resolve(Some("auto"), None, false, None, Some("xterm"), Some("0;15"));
        assert_eq!(colorfgbg_light.depth, ColorDepth::Ansi16);
        assert_eq!(colorfgbg_light.polarity, ThemePolarity::Light);
    }
}
