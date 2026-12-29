//! Inert VT display. Control strings never reach an OS callback or an allocator.
use crate::protocol::GridSize;
use serde::Serialize;
use std::collections::VecDeque;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use vte::{Params, Parser, Perform};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_LINES: usize = 10_000;
pub const MAX_HISTORY: usize = 16 * 1024 * 1024;
pub const MAX_CONTROL_STRING: usize = 4096;
const MAX_CLUSTER: usize = 128;
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Color {
    #[default]
    Default,
    Index(u8),
    Rgb(u8, u8, u8),
}
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Style {
    pub fg: Color,
    pub bg: Color,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
    pub strike: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Cell {
    pub text: String,
    pub width: u8,
    pub style: Style,
}
impl Cell {
    fn blank(style: Style) -> Self {
        Self {
            text: String::new(),
            width: 1,
            style,
        }
    }
}
impl Drop for Cell {
    fn drop(&mut self) {
        self.text.zeroize()
    }
}
type Line = Vec<Cell>;
fn line(cols: usize) -> Line {
    vec![Cell::blank(Style::default()); cols]
}
fn cost(row: &Line) -> usize {
    size_of::<Line>()
        + row.capacity() * size_of::<Cell>()
        + row.iter().map(|c| c.text.capacity()).sum::<usize>()
}
fn erase(row: &mut [Cell], mut start: usize, mut end: usize, style: Style) {
    if start >= end {
        return;
    }
    if row[start].width == 0 {
        start = start.saturating_sub(1)
    }
    if end < row.len() && row[end].width == 0 {
        end += 1
    }
    for c in &mut row[start..end] {
        *c = Cell::blank(style)
    }
}
#[derive(Serialize)]
struct Screen {
    cells: Vec<Line>,
    x: usize,
    y: usize,
    top: usize,
    bottom: usize,
    wrap_pending: bool,
    saved: (usize, usize),
    style: Style,
}
impl Screen {
    fn new(cols: usize, rows: usize) -> Self {
        Self {
            cells: (0..rows).map(|_| line(cols)).collect(),
            x: 0,
            y: 0,
            top: 0,
            bottom: rows - 1,
            wrap_pending: false,
            saved: (0, 0),
            style: Style::default(),
        }
    }
    fn resize(&mut self, w: usize, h: usize) {
        self.cells.resize_with(h, || line(w));
        for row in &mut self.cells {
            row.resize_with(w, || Cell::blank(Style::default()));
            if row[w - 1].width == 2 {
                row[w - 1] = Cell::blank(Style::default())
            }
        }
        self.x = self.x.min(w - 1);
        self.y = self.y.min(h - 1);
        self.saved = (self.saved.0.min(w - 1), self.saved.1.min(h - 1));
        self.top = 0;
        self.bottom = h - 1;
        self.wrap_pending = false;
    }
}
struct Grid {
    active: Screen,
    other: Screen,
    alternate: bool,
    w: usize,
    h: usize,
    dirty: Vec<bool>,
    history: VecDeque<Line>,
    history_bytes: usize,
    show_cursor: bool,
    application_cursor: bool,
    bracketed: bool,
    auto_wrap: bool,
    origin: bool,
}
impl Grid {
    fn new(w: usize, h: usize) -> Self {
        Self {
            active: Screen::new(w, h),
            other: Screen::new(w, h),
            w,
            h,
            alternate: false,
            dirty: vec![true; h],
            history: VecDeque::new(),
            history_bytes: 0,
            show_cursor: true,
            application_cursor: false,
            bracketed: false,
            auto_wrap: true,
            origin: false,
        }
    }
    fn scroll(&mut self, up: bool) {
        let s = &mut self.active;
        let (a, b) = (s.top, s.bottom);
        let old = s.cells.remove(if up { a } else { b });
        if up && a == 0 && b + 1 == self.h && !self.alternate {
            self.history_bytes += cost(&old);
            self.history.push_back(old);
            // cost includes occupied line descriptors. Also reserve space for
            // spare slots in the deque's allocation.
            while self.history.len() > MAX_LINES
                || self.history_bytes
                    + (self.history.capacity() - self.history.len()) * size_of::<Line>()
                    > MAX_HISTORY
            {
                self.history_bytes -= cost(&self.history.pop_front().unwrap());
            }
        }
        s.cells.insert(if up { b } else { a }, line(self.w));
        self.dirty[a..=b].fill(true)
    }
    fn lf(&mut self) {
        self.active.wrap_pending = false;
        if self.active.y == self.active.bottom {
            self.scroll(true)
        } else {
            self.active.y = (self.active.y + 1).min(self.h - 1)
        }
    }
    fn prev_cluster(&mut self, c: char) -> bool {
        if self.active.x == 0 && !self.active.wrap_pending {
            return false;
        }
        let old_y = self.active.y;
        let mut x = if self.active.wrap_pending {
            self.active.x
        } else {
            self.active.x - 1
        };
        if self.active.cells[old_y][x].width == 0 {
            x = x.saturating_sub(1);
        }
        let existing_text = &self.active.cells[old_y][x].text;
        if existing_text.is_empty() || (c.is_ascii() && existing_text.is_ascii()) {
            return false;
        }
        let mut text = Zeroizing::new(existing_text.clone());
        text.push(c);
        if text.graphemes(true).nth(1).is_some() {
            return false;
        }
        if text.len() > MAX_CLUSTER {
            return true;
        }
        let width = text.as_str().width().clamp(1, 2);
        if x + width > self.w {
            if !self.auto_wrap {
                return true;
            }
            let cell_style = self.active.cells[old_y][x].style;
            let fill_style = self.active.style;
            erase(&mut self.active.cells[old_y], x, x + 1, fill_style);
            self.dirty[old_y] = true;
            self.active.x = 0;
            self.lf();
            let new_y = self.active.y;
            let row = &mut self.active.cells[new_y];
            erase(row, 0, width, fill_style);
            row[0] = Cell {
                text: text.to_string(),
                width: width as u8,
                style: cell_style,
            };
            if width == 2 {
                row[1].width = 0;
            }
            self.dirty[new_y] = true;
            self.active.wrap_pending = width == self.w;
            self.active.x = width.min(self.w - 1);
            return true;
        }
        let s = &mut self.active;
        let row = &mut s.cells[old_y];
        if width != usize::from(row[x].width) {
            if width == 2 {
                erase(row, x + 1, x + 2, s.style);
                row[x + 1].width = 0
            } else {
                row[x + 1] = Cell::blank(s.style)
            }
            row[x].width = width as u8;
            s.wrap_pending = x + width == self.w;
            s.x = (x + width).min(self.w - 1);
        }
        row[x].text.push(c);
        self.dirty[old_y] = true;
        true
    }
    fn clear(&mut self, y: usize, a: usize, b: usize) {
        erase(&mut self.active.cells[y], a, b, self.active.style);
        self.dirty[y] = true
    }
    fn mode(&mut self, code: u16, on: bool) {
        match code {
            1 => self.application_cursor = on,
            6 => {
                self.origin = on;
                self.active.x = 0;
                self.active.y = if on { self.active.top } else { 0 };
                self.active.wrap_pending = false;
            }
            7 => {
                self.auto_wrap = on;
                if !on {
                    self.active.wrap_pending = false;
                }
            }
            25 => self.show_cursor = on,
            47 | 1047 | 1049 if self.alternate != on => {
                std::mem::swap(&mut self.active, &mut self.other);
                if on && code != 47 {
                    self.active = Screen::new(self.w, self.h);
                }
                self.active.wrap_pending = false;
                self.alternate = on;
                self.dirty.fill(true);
            }
            2004 => self.bracketed = on,
            _ => {}
        }
    }
    fn sgr(&mut self, params: &Params) {
        let s = &mut self.active.style;
        let groups: Vec<&[u16]> = params.iter().collect();
        if groups.is_empty() {
            *s = Style::default();
            return;
        }
        let mut i = 0;
        while i < groups.len() {
            let group = groups[i];
            i += 1;
            let Some(&code) = group.first() else {
                continue;
            };
            match code {
                0 if group.len() == 1 => *s = Style::default(),
                1 if group.len() == 1 => s.bold = true,
                2 if group.len() == 1 => s.dim = true,
                3 if group.len() == 1 => s.italic = true,
                4 => {
                    s.underline = match group.get(1).copied() {
                        Some(0) => false,
                        Some(1..=5) | None => true,
                        Some(_) => s.underline,
                    };
                }
                7 if group.len() == 1 => s.inverse = true,
                9 if group.len() == 1 => s.strike = true,
                22 if group.len() == 1 => {
                    s.bold = false;
                    s.dim = false;
                }
                23 if group.len() == 1 => s.italic = false,
                24 if group.len() == 1 => s.underline = false,
                27 if group.len() == 1 => s.inverse = false,
                29 if group.len() == 1 => s.strike = false,
                30..=37 if group.len() == 1 => s.fg = Color::Index(code as u8 - 30),
                40..=47 if group.len() == 1 => s.bg = Color::Index(code as u8 - 40),
                90..=97 if group.len() == 1 => s.fg = Color::Index(code as u8 - 82),
                100..=107 if group.len() == 1 => s.bg = Color::Index(code as u8 - 92),
                39 if group.len() == 1 => s.fg = Color::Default,
                49 if group.len() == 1 => s.bg = Color::Default,
                38 | 48 => {
                    let color = if group.len() > 1 {
                        // Colon-separated ITU T.416 subparameters (`38:2:cs:r:g:b`, `38:2::r:g:b`,
                        // shorthand `38:2:r:g:b`, or `38:5:idx`).
                        match &group[1..] {
                            [5, n, ..] if *n <= 255 => Some(Color::Index(*n as u8)),
                            [2, _cs, r, g, b, ..] if (*r | *g | *b) <= 255 => {
                                Some(Color::Rgb(*r as u8, *g as u8, *b as u8))
                            }
                            [2, r, g, b] if (*r | *g | *b) <= 255 => {
                                Some(Color::Rgb(*r as u8, *g as u8, *b as u8))
                            }
                            _ => None,
                        }
                    } else {
                        // Semicolon-separated parameters (`38;5;idx` or `38;2;r;g;b`).
                        let next_u16 = |idx: usize| -> Option<u16> {
                            let g = groups.get(idx)?;
                            (g.len() == 1).then_some(g[0])
                        };
                        match next_u16(i) {
                            Some(5) => match next_u16(i + 1) {
                                Some(n) if n <= 255 => {
                                    i += 2;
                                    Some(Color::Index(n as u8))
                                }
                                _ => break,
                            },
                            Some(2) => match (next_u16(i + 1), next_u16(i + 2), next_u16(i + 3)) {
                                (Some(r), Some(g), Some(b)) if (r | g | b) <= 255 => {
                                    i += 4;
                                    Some(Color::Rgb(r as u8, g as u8, b as u8))
                                }
                                _ => break,
                            },
                            _ => break,
                        }
                    };
                    if let Some(color) = color {
                        if code == 38 {
                            s.fg = color;
                        } else {
                            s.bg = color;
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

impl Perform for Grid {
    fn print(&mut self, c: char) {
        if c.is_control() || self.prev_cluster(c) {
            return;
        }
        let width = c.width().unwrap_or(0).min(2);
        if width == 0 {
            return;
        }
        if self.active.wrap_pending || self.active.x + width > self.w {
            if self.auto_wrap {
                self.active.x = 0;
                self.lf()
            } else if width == 2 {
                return;
            }
        }
        let s = &mut self.active;
        let row = &mut s.cells[s.y];
        erase(row, s.x, s.x + width, s.style);
        row[s.x] = Cell {
            text: c.to_string(),
            width: width as u8,
            style: s.style,
        };
        if width == 2 {
            row[s.x + 1].width = 0
        }
        self.dirty[s.y] = true;
        s.wrap_pending = s.x + width == self.w;
        s.x = (s.x + width).min(self.w - 1);
    }
    fn execute(&mut self, b: u8) {
        match b {
            8 => self.active.x = self.active.x.saturating_sub(1),
            9 => self.active.x = ((self.active.x / 8 + 1) * 8).min(self.w - 1),
            10..=12 => self.lf(),
            13 => self.active.x = 0,
            _ => return,
        }
        self.active.wrap_pending = false
    }
    fn esc_dispatch(&mut self, inter: &[u8], ignore: bool, b: u8) {
        if ignore || !inter.is_empty() {
            return;
        }
        let s = &mut self.active;
        s.wrap_pending = false;
        match b {
            b'7' => s.saved = (s.x, s.y),
            b'8' => (s.x, s.y) = s.saved,
            b'D' => self.lf(),
            b'E' => {
                s.x = 0;
                self.lf()
            }
            b'M' if s.y == s.top => self.scroll(false),
            b'M' => s.y = s.y.saturating_sub(1),
            b'c' => *self = Self::new(self.w, self.h),
            _ => {}
        }
    }
    fn csi_dispatch(&mut self, params: &Params, inter: &[u8], ignore: bool, action: char) {
        if ignore {
            return;
        }
        if inter.is_empty() && action == 'm' {
            self.sgr(params);
            return;
        }
        let p: Vec<_> = params
            .iter()
            .filter_map(|sub| sub.first().copied())
            .collect();
        if inter == b"?" && matches!(action, 'h' | 'l') {
            for code in p {
                self.mode(code, action == 'h')
            }
            return;
        }
        if !inter.is_empty() {
            return;
        }
        let a = usize::from(p.first().copied().unwrap_or(0));
        let n = a.max(1);
        let b = usize::from(p.get(1).copied().unwrap_or(0));
        let s = &mut self.active;
        let (x, y) = (s.x, s.y);
        let (top, bot) = if self.origin {
            (s.top, s.bottom)
        } else {
            (0, self.h - 1)
        };
        s.wrap_pending = false;
        match action {
            'A' => s.y = y.saturating_sub(n).max(top),
            'B' | 'e' => s.y = (y + n).min(bot),
            'C' | 'a' => s.x = (x + n).min(self.w - 1),
            'D' => s.x = x.saturating_sub(n),
            'E' => {
                s.x = 0;
                s.y = (y + n).min(bot)
            }
            'F' => {
                s.x = 0;
                s.y = y.saturating_sub(n).max(top)
            }
            'G' | '\x60' => s.x = (n - 1).min(self.w - 1),
            'd' => s.y = (top + n - 1).min(bot),
            'H' | 'f' => {
                s.x = b.saturating_sub(1).min(self.w - 1);
                s.y = (top + n - 1).min(bot)
            }
            's' => s.saved = (x, y),
            'u' => (s.x, s.y) = s.saved,
            'r' => {
                let end = if b == 0 { self.h } else { b };
                if n < end && end <= self.h {
                    s.top = n - 1;
                    s.bottom = end - 1;
                    s.x = 0;
                    s.y = if self.origin { s.top } else { 0 }
                }
            }
            'S' | 'T' => {
                for _ in 0..n.min(s.bottom + 1 - s.top) {
                    self.scroll(action == 'S')
                }
            }
            'J' => match a {
                0 => {
                    self.clear(y, x, self.w);
                    for i in y + 1..self.h {
                        self.clear(i, 0, self.w)
                    }
                }
                1 => {
                    for i in 0..y {
                        self.clear(i, 0, self.w)
                    }
                    self.clear(y, 0, x + 1)
                }
                2 => {
                    for i in 0..self.h {
                        self.clear(i, 0, self.w)
                    }
                }
                3 => {
                    self.history.clear();
                    self.history_bytes = 0
                }
                _ => {}
            },
            'K' => match a {
                0 => self.clear(y, x, self.w),
                1 => self.clear(y, 0, x + 1),
                2 => self.clear(y, 0, self.w),
                _ => {}
            },
            'X' => self.clear(y, x, (x + n).min(self.w)),
            _ => {}
        }
    }
}

#[derive(Default)]
enum Filter {
    #[default]
    Ground,
    Escape,
    String {
        osc: bool,
        esc: bool,
        count: usize,
    },
}
pub struct VtTerminal {
    parser: Parser,
    grid: Grid,
    filter: Filter,
}
#[derive(Clone, Copy)]
pub enum Key {
    Up,
    Down,
    Right,
    Left,
    CtrlC,
    Enter,
    Backspace,
    Tab,
}
impl VtTerminal {
    pub fn new(size: GridSize) -> Self {
        Self {
            parser: Parser::new(),
            grid: Grid::new(size.cols() as usize, size.rows() as usize),
            filter: Filter::Ground,
        }
    }
    pub fn feed(&mut self, bytes: &[u8]) {
        let old = self.cursor();
        for &b in bytes {
            match self.filter {
                Filter::Ground if b == 27 => self.filter = Filter::Escape,
                Filter::Escape if matches!(b, b']' | b'P' | b'_' | b'^' | b'X') => {
                    self.filter = Filter::String {
                        osc: b == b']',
                        esc: false,
                        count: 0,
                    };
                    self.parser = Parser::new();
                }
                Filter::String { osc, esc, count } => {
                    // Store no payload. Quarantine oversize strings until ST,
                    // cancellation, or the OSC bell, even across frames.
                    self.filter = if (esc && b == b'\\')
                        || (osc && b == 7)
                        || matches!(b, 24 | 26)
                        || (count == MAX_CONTROL_STRING && matches!(b, b'\r' | b'\n'))
                    {
                        Filter::Ground
                    } else {
                        Filter::String {
                            osc,
                            esc: b == 27,
                            count: (count + 1).min(MAX_CONTROL_STRING),
                        }
                    };
                }
                Filter::Escape if b == 27 => {}
                Filter::Escape => {
                    self.parser.advance(&mut self.grid, &[27, b]);
                    self.filter = Filter::Ground
                }
                Filter::Ground => self.parser.advance(&mut self.grid, &[b]),
            }
        }
        if old != self.cursor() {
            self.grid.dirty[old.1] = true;
            self.grid.dirty[self.grid.active.y] = true
        }
    }
    pub fn resize(&mut self, size: GridSize) {
        let (w, h) = (size.cols() as usize, size.rows() as usize);
        self.grid.active.resize(w, h);
        self.grid.other.resize(w, h);
        self.grid.w = w;
        self.grid.h = h;
        self.grid.dirty = vec![true; h]
    }
    pub fn cells(&self) -> &[Line] {
        &self.grid.active.cells
    }
    pub fn cursor(&self) -> (usize, usize, bool) {
        (
            self.grid.active.x,
            self.grid.active.y,
            self.grid.show_cursor,
        )
    }
    pub fn alternate(&self) -> bool {
        self.grid.alternate
    }
    pub fn scroll_region(&self) -> (usize, usize) {
        (self.grid.active.top, self.grid.active.bottom)
    }
    pub fn history(&self) -> &VecDeque<Line> {
        &self.grid.history
    }
    pub fn history_bytes(&self) -> usize {
        self.grid.history_bytes
    }
    pub fn take_dirty(&mut self) -> Vec<usize> {
        self.grid
            .dirty
            .iter_mut()
            .enumerate()
            .filter_map(|(i, d)| std::mem::take(d).then_some(i))
            .collect()
    }
    /// Inclusive first cell, exclusive last column. Positions use (column,row).
    pub fn selection(&self, from: (usize, usize), to: (usize, usize)) -> String {
        let mut out = String::new();
        for y in from.1..=to.1.min(self.grid.h - 1) {
            if y > from.1 {
                out.push('\n')
            }
            let a = if y == from.1 { from.0 } else { 0 };
            let b = if y == to.1 { to.0 } else { self.grid.w };
            for cell in self.cells()[y].iter().take(b).skip(a) {
                if cell.width != 0 {
                    out.push_str(if cell.text.is_empty() {
                        " "
                    } else {
                        &cell.text
                    })
                }
            }
        }
        out
    }
    pub fn row_text(&self, y: usize) -> String {
        self.selection((0, y), (self.grid.w, y))
    }
    pub fn search_rows(&self, needle: &str) -> Vec<usize> {
        (0..self.grid.h)
            .filter(|&y| !needle.is_empty() && self.row_text(y).contains(needle))
            .collect()
    }
    pub fn encode_key(&self, k: Key) -> Vec<u8> {
        let b = match k {
            Key::CtrlC => return vec![3],
            Key::Enter => return vec![13],
            Key::Backspace => return vec![127],
            Key::Tab => return vec![9],
            Key::Up => b'A',
            Key::Down => b'B',
            Key::Right => b'C',
            Key::Left => b'D',
        };
        vec![
            27,
            if self.grid.application_cursor {
                b'O'
            } else {
                b'['
            },
            b,
        ]
    }
    pub fn multiline(s: &str) -> bool {
        s.contains(['\r', '\n', '\u{85}', '\u{2028}', '\u{2029}'])
    }
    pub fn paste(&self, s: &str, confirmed: bool) -> Option<Zeroizing<Vec<u8>>> {
        if (!confirmed && Self::multiline(s))
            || s.chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        {
            return None;
        }
        Some(Zeroizing::new(if self.grid.bracketed {
            format!("\x1b[200~{s}\x1b[201~").into_bytes()
        } else {
            s.as_bytes().to_vec()
        }))
    }
    pub fn reset_and_zeroize(&mut self) {
        self.grid = Grid::new(self.grid.w, self.grid.h);
        self.parser = Parser::new();
        self.filter = Filter::Ground;
    }
}

#[cfg(test)]
mod u_t01 {
    use super::*;
    fn vt() -> VtTerminal {
        VtTerminal::new(GridSize::new(10, 4).unwrap())
    }
    #[test]
    fn utf8_color_and_double_width_overwrite() {
        let mut v = vt();
        for &b in "\x1b[1;94;48;5;173m你🍇e\u{301}".as_bytes() {
            v.feed(&[b])
        }
        assert_eq!(v.cursor(), (5, 0, true));
        assert_eq!(v.cells()[0][4].text, "e\u{301}");
        assert_eq!(v.cells()[0][1].width, 0);
        assert_eq!(v.cells()[0][2].style.fg, Color::Index(12));
        assert_eq!(v.cells()[0][2].style.bg, Color::Index(173));
        v.feed(b"\r\x1b[CX");
        assert_eq!(v.selection((0, 0), (2, 0)), " X");
        v.feed(b"\x1b[2K\x1b[0m\rhello\x08!\tT");
        assert_eq!(v.row_text(0), "hell!   T ")
    }
    #[test]
    fn alternate_cursor_modes_and_dirty_rows() {
        let mut v = vt();
        assert_eq!(v.take_dirty(), [0, 1, 2, 3]);
        v.feed(b"main");
        assert_eq!(v.take_dirty(), [0]);
        v.feed(b"\x1b[?1049h\x1b[?25l\x1b[?1hX");
        assert!(v.alternate());
        assert_eq!(v.cursor(), (1, 0, false));
        assert_eq!(v.encode_key(Key::Up), b"\x1bOA");
        v.feed(b"\x1b[?1049l\x1b[?25h\x1b[?1l");
        assert_eq!(v.cursor(), (4, 0, true));
        assert_eq!(v.row_text(0).trim(), "main");
        assert_eq!(v.encode_key(Key::CtrlC), [3]);
        assert_eq!(v.encode_key(Key::Up), b"\x1b[A")
    }
    #[test]
    fn wrap_and_scroll_region() {
        let mut v = vt();
        v.feed(b"A\x1b[2;3r\x1b[2;1H1234567890xy\r\nthird");
        assert_eq!(v.row_text(0).trim(), "A");
        assert_eq!(v.row_text(1).trim(), "xy");
        assert_eq!(v.row_text(2).trim(), "third");
        assert!(v.history().is_empty());
        v.feed(b"\x1b[?7l\x1b[4;10Hyz");
        assert_eq!(v.cells()[3][9].text, "z");
        v.resize(GridSize::new(2, 1).unwrap());
        assert_eq!(v.cursor(), (1, 0, true))
    }
    #[test]
    fn colon_separated_truecolor_preserves_subparameter_boundaries() {
        let mut v = vt();
        // Omitted colorspace ID (`38:2::255:0:0` and `48:2::10:20:30`) must NOT
        // shift RGB components or interpret trailing 0 as SGR reset.
        v.feed(b"\x1b[38:2::255:0:0;48:2::10:20:30;1mR");
        let cell = &v.cells()[0][0];
        assert_eq!(cell.text, "R");
        assert_eq!(cell.style.fg, Color::Rgb(255, 0, 0));
        assert_eq!(cell.style.bg, Color::Rgb(10, 20, 30));
        assert!(cell.style.bold);

        // Explicit colorspace ID + colon 256-color + 5-subparam shorthand.
        v.feed(b"\x1b[0;38:2:0:12:34:56;48:5:200mA\x1b[38:2:7:8:9mB");
        assert_eq!(v.cells()[0][1].style.fg, Color::Rgb(12, 34, 56));
        assert_eq!(v.cells()[0][1].style.bg, Color::Index(200));
        assert!(!v.cells()[0][1].style.bold);
        assert_eq!(v.cells()[0][2].style.fg, Color::Rgb(7, 8, 9));
    }
    #[test]
    fn eol_variation_selector_widening_wraps_cleanly() {
        let mut v = VtTerminal::new(GridSize::new(2, 2).unwrap());
        v.take_dirty();
        v.feed("A#\u{FE0F}".as_bytes());
        assert_eq!(v.row_text(0), "A ");
        assert_eq!(v.row_text(1), "#\u{FE0F}");
        assert_eq!(v.cells()[0][1].text, "");
        assert_eq!(v.cells()[0][1].width, 1);
        assert_eq!(v.cells()[1][0].text, "#\u{FE0F}");
        assert_eq!(v.cells()[1][0].width, 2);
        assert_eq!(v.cells()[1][1].width, 0);
        assert_eq!(v.cursor(), (1, 1, true));
        assert_eq!(v.take_dirty(), [0, 1]);

        // Subsequent character wraps after the full-width 2-cell cluster on row 1.
        v.feed(b"Z");
        assert_eq!(v.row_text(0), "#\u{FE0F}");
        assert_eq!(v.row_text(1), "Z ");
    }
    #[test]
    fn decom_switch_clears_wrap_pending() {
        let mut v = VtTerminal::new(GridSize::new(4, 2).unwrap());
        v.feed(b"ABCD\x1b[?6hZ");
        assert_eq!(v.row_text(0), "ZBCD");
        assert_eq!(v.row_text(1), "    ");
        assert_eq!(v.cursor(), (1, 0, true));
    }
}
#[cfg(test)]
mod u_t02 {
    use super::*;
    fn vt() -> VtTerminal {
        VtTerminal::new(GridSize::new(12, 2).unwrap())
    }
    #[test]
    fn paste_guard_and_reset() {
        let mut v = vt();
        v.feed(b"secret\x1b[?1049h\x1b[?2004h");
        assert!(v.paste("x\ry", false).is_none());
        assert!(v.paste("x\x1b[201~", true).is_none());
        assert_eq!(&*v.paste("a\nb", true).unwrap(), b"\x1b[200~a\nb\x1b[201~");
        v.feed(b"\xf0\x9f");
        v.reset_and_zeroize();
        v.feed(b"\x1b[?1049lOK");
        assert_eq!(v.row_text(0).trim(), "OK");
        assert_eq!(&*v.paste("a", false).unwrap(), b"a")
    }
    #[test]
    fn invalid_utf8_and_oversize_controls() {
        let mut v = vt();
        v.feed(b"\xff\x00\x07\x1b]52;c;");
        v.feed(&[b'a'; 4097]);
        v.feed(b"\x07\x1bPq");
        v.feed(&[b'x'; 8192]);
        v.feed(b"\x1b\\done");
        assert!(v.row_text(0).contains("done"));
        assert!(v.history().is_empty());
        v.feed(b"\x1bPq");
        v.feed(&[b'a'; 4097]);
        v.feed(b"\r\nOK");
        assert!(v.row_text(1).contains("OK"));
        for _ in 0..1000 {
            v.feed("\u{301}".as_bytes())
        }
        assert!(
            v.cells()
                .iter()
                .flatten()
                .all(|c| c.text.len() <= MAX_CLUSTER)
        )
    }
    #[test]
    fn line_limit() {
        let mut v = vt();
        for _ in 0..100_000 {
            v.feed(b"\n")
        }
        assert_eq!(v.history().len(), MAX_LINES);
        assert!(v.history_bytes() <= MAX_HISTORY)
    }
}
