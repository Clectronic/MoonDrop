use moondrop_terminal::{
    protocol::GridSize,
    vt::{Color, MAX_HISTORY, MAX_LINES, VtTerminal},
};
use serde_json::json;

fn vt() -> VtTerminal {
    VtTerminal::new(GridSize::new(12, 4).unwrap())
}
#[test]
fn grid_golden() {
    let mut v = vt();
    v.feed(
        "\x1b[2;4r\x1b[1;31;48;2;7;8;9m中e\u{301}👩‍💻\x1b[0m\r\n1234\rZ\x1b[K\x1b[?25l".as_bytes(),
    );
    let row = &v.cells()[0];
    let actual = json!({
        "cells":row[..5].iter().map(|c|(&c.text,c.width)).collect::<Vec<_>>(),
        "style":row[0].style, "cursor":v.cursor(),"region":v.scroll_region(),
        "screen":[v.row_text(0),v.row_text(1),v.row_text(2),v.row_text(3)]
    });
    assert_eq!(
        actual,
        json!({
            "cells":[["中",2],["",0],["e\u{301}",1],["👩‍💻",2],["",0]],
            "style":{"fg":{"Index":1},"bg":{"Rgb":[7,8,9]},"bold":true,"dim":false,
                "italic":false,"inverse":false,"underline":false,"strike":false},
            "cursor":[1,1,false],"region":[1,3],
            "screen":["中e\u{301}👩‍💻       ","Z           ","            ","            "]
        })
    );
}
#[test]
fn byte_chunks() {
    let bytes = "🧑🏽‍🚀🇨🇳中文A\u{301}\r\n\x1b[?1049hOTHER\x1b[?1049l\x1b[38;5;187mZ".as_bytes();
    let mut whole = vt();
    whole.feed(bytes);
    for size in 1..=bytes.len() {
        let mut split = vt();
        for part in bytes.chunks(size) {
            split.feed(part)
        }
        assert_eq!(split.cells(), whole.cells());
        assert_eq!(split.cursor(), whole.cursor())
    }
    assert_eq!(whole.cells()[0][0].text, "🧑🏽‍🚀");
    assert_eq!(whole.cells()[0][2].text, "🇨🇳");
    assert_eq!(whole.cells()[1][0].style.fg, Color::Index(187))
}
#[test]
fn hostile_strings() {
    let mut v = vt();
    for begin in ["\x1b]52;c;", "\x1b]0;", "\x1b]8;;", "\x1bPq", "\x1b_"] {
        v.feed(begin.as_bytes());
        v.feed(&vec![b'x'; 100_000]);
        v.feed(b"\x1b[2J\x1b\\OK")
    }
    assert_eq!(v.row_text(0), "OKOKOKOKOK  ");
    v.feed(b"\x1b]52;c;ignore\x07!\x1b]8;;url\x07#");
    assert_eq!(v.row_text(0), "OKOKOKOKOK!#")
}
#[test]
fn bounded_scrollback() {
    let mut v = VtTerminal::new(GridSize::new(48, 4).unwrap());
    for _ in 0..100_000 {
        v.feed(b"data\r\n")
    }
    assert!(v.history_bytes() <= MAX_HISTORY);
    assert!(v.history().len() < MAX_LINES && !v.history().is_empty());
    v.reset_and_zeroize();
    assert_eq!(v.history().len(), 0);
    assert_eq!(v.history_bytes(), 0);
    assert!(v.cells().iter().flatten().all(|c| c.text.is_empty()))
}

#[test]
fn colon_truecolor_eol_fe0f_and_decom_golden() {
    // T-10: colon-separated truecolor with omitted colorspace slot.
    let mut color = VtTerminal::new(GridSize::new(6, 1).unwrap());
    color.feed(b"\x1b[38:2::255:0:0;48:2::1:2:3mR\x1b[0mN");
    assert_eq!(
        json!({
            "fg": color.cells()[0][0].style.fg,
            "bg": color.cells()[0][0].style.bg,
            "next_fg": color.cells()[0][1].style.fg,
            "row": color.row_text(0),
        }),
        json!({
            "fg": {"Rgb": [255, 0, 0]},
            "bg": {"Rgb": [1, 2, 3]},
            "next_fg": "Default",
            "row": "RN    ",
        })
    );

    // T-11: end-of-line emoji variation selector (U+FE0F) widening wraps full cluster.
    let mut eol = VtTerminal::new(GridSize::new(4, 2).unwrap());
    eol.feed("123#\u{FE0F}Z".as_bytes());
    assert_eq!(
        json!({
            "screen": [eol.row_text(0), eol.row_text(1)],
            "cursor": eol.cursor(),
            "cell": [&eol.cells()[1][0].text, eol.cells()[1][0].width],
        }),
        json!({
            "screen": ["123 ", "#\u{FE0F}Z "],
            "cursor": [3, 1, true],
            "cell": ["#\u{FE0F}", 2],
        })
    );

    // T-12: DECOM (?6h / ?6l) clears pending wrap after filling a full line.
    let mut decom = VtTerminal::new(GridSize::new(4, 3).unwrap());
    decom.feed(b"\x1b[2;3rABCD\x1b[?6hZ123\x1b[?6lQ");
    assert_eq!(
        json!({
            "screen": [decom.row_text(0), decom.row_text(1), decom.row_text(2)],
            "cursor": decom.cursor(),
        }),
        json!({
            "screen": ["QBCD", "Z123", "    "],
            "cursor": [1, 0, true],
        })
    );
}
