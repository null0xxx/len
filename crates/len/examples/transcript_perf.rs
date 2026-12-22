//! Run with cargo run --release -p len --example transcript_perf.
use len::ui::tui::{
    theme::{ColorDepth, Theme, ThemePolarity},
    transcript::TranscriptState,
};
use len_core::{ToolStatus, TurnId};
use ratatui::{buffer::Buffer, layout::Rect};
use std::time::Instant;

fn main() {
    let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
    for run in 0..6 {
        let mut ts = TranscriptState::new(true, false);
        for i in 1..=1000 {
            let turn = TurnId::new(i);
            ts.push_user_prompt(turn, &format!("Prompt {i}"));
            ts.append_reasoning_delta(turn, "Inspecting source");
            for id in ["a", "b"] {
                ts.push_tool_started(turn, id, "read_file", "{}");
                ts.finish_tool_call(
                    turn,
                    id,
                    ToolStatus::Succeeded,
                    None,
                    Some("line\n".repeat(12)),
                    3,
                );
            }
            ts.append_content_delta(turn, "Response 界\n\n```rust\nlet value = 42;\n```\n");
            if i < 1000 {
                ts.finalize_turn_markdown(turn);
            }
        }
        let mut area = Rect::new(0, 0, 80, 24);
        let mut buf = Buffer::empty(area);
        let mut samples = [0; 141];
        for (i, sample) in samples.iter_mut().enumerate() {
            let start = Instant::now();
            match i {
                0 => (),
                1..=100 => ts.append_content_delta(TurnId::new(1000), " tail"),
                101..=120 => ts.toggle_tools(),
                _ => {
                    area = if i % 2 == 1 {
                        Rect::new(0, 0, 120, 35)
                    } else {
                        Rect::new(0, 0, 80, 24)
                    };
                    buf.resize(area);
                }
            }
            buf.reset();
            ts.render_to_buffer(area, &mut buf, &theme);
            std::hint::black_box(&buf);
            *sample = start.elapsed().as_nanos();
        }
        if run > 0 {
            println!("{samples:?}");
        }
    }
}
