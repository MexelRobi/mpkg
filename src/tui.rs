use anyhow::{Context, Result};
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
    Frame, Terminal,
};
use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    time::Duration,
};

use crate::{
    biometric, installer, privilege, registry,
    security::ASK_LIST,
};

const TOUCH_ID_PATH: &str = "/etc/pam.d/sudo_local";

#[derive(Clone)]
struct PackageItem {
    repo: String,
    files: Vec<String>,
    noclean: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Modal {
    Install,
    Uninstall,
}

struct App {
    packages: Vec<PackageItem>,
    selected: usize,
    list_state: ListState,
    filter: String,
    filter_mode: bool,
    modal: Option<Modal>,
    install_input: String,
    noclean: bool,
    status: String,
    touch_id_on: bool,
}

impl App {
    fn new() -> Result<Self> {
        let mut app = Self {
            packages: Vec::new(),
            selected: 0,
            list_state: ListState::default(),
            filter: String::new(),
            filter_mode: false,
            modal: None,
            install_input: String::new(),
            noclean: false,
            status: String::from("Ready"),
            touch_id_on: touch_id_on(),
        };
        app.reload()?;
        app.list_state.select(Some(0));
        Ok(app)
    }

    fn reload(&mut self) -> Result<()> {
        let db = registry::load_db()?;
        let mut packages: Vec<_> = db
            .into_iter()
            .map(|(repo, entry)| PackageItem {
                repo,
                files: entry.files,
                noclean: entry.noclean,
            })
            .collect();
        packages.sort_by(|a, b| a.repo.cmp(&b.repo));
        self.packages = packages;
        self.touch_id_on = touch_id_on();
        self.selected = self.selected.min(self.filtered().len().saturating_sub(1));
        self.list_state.select(Some(self.selected));
        Ok(())
    }

    fn filtered(&self) -> Vec<&PackageItem> {
        self.packages
            .iter()
            .filter(|package| {
                self.filter.is_empty()
                    || package
                        .repo
                        .to_ascii_lowercase()
                        .contains(&self.filter.to_ascii_lowercase())
            })
            .collect()
    }

    fn selected_package(&self) -> Option<&PackageItem> {
        self.filtered().get(self.selected).copied()
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.filtered().len();
        if len == 0 {
            self.selected = 0;
            self.list_state.select(None);
            return;
        }
        let next = (self.selected as isize + delta).clamp(0, len as isize - 1) as usize;
        self.selected = next;
        self.list_state.select(Some(next));
    }

    fn update_filter(&mut self) {
        self.selected = 0;
        self.list_state.select(if self.filtered().is_empty() {
            None
        } else {
            Some(0)
        });
    }
}

struct TerminalGuard {
    active: bool,
}

impl TerminalGuard {
    fn restore(&mut self) {
        if !self.active {
            return;
        }
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        let _ = disable_raw_mode();
        self.active = false;
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

fn touch_id_on() -> bool {
    let Ok(content) = fs::read_to_string(TOUCH_ID_PATH) else {
        return false;
    };
    content.lines().any(|line| {
        let line = line.trim_start();
        !line.starts_with('#') && line.contains("pam_tid.so")
    })
}

fn ask_list_path(path: &str) -> bool {
    ASK_LIST.iter().any(|prefix| {
        path == *prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
    })
}

fn draw(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(7),
            Constraint::Length(3),
        ])
        .split(area);

    let root = if privilege::is_root() {
        "ROOT"
    } else {
        "USER"
    };
    let touch = if app.touch_id_on {
        "Touch ID: ON"
    } else {
        "Touch ID: OFF"
    };
    let header = Paragraph::new(vec![
        Line::from(vec![Span::styled(
            "mpkg // macOS Package Manager",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )]),
        Line::from(vec![
            Span::raw(format!("Packages: {}  ", app.packages.len())),
            Span::styled(
                format!("[{root}]"),
                if privilege::is_root() {
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::Green)
                },
            ),
            Span::raw(format!("  {touch}")),
        ]),
    ])
    .block(Block::default().borders(Borders::ALL).title("mpkg"));
    frame.render_widget(header, chunks[0]);

    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(chunks[1]);
    let filtered = app.filtered();
    let items: Vec<ListItem<'_>> = filtered
        .iter()
        .map(|package| {
            let badge = if package.noclean {
                " [NO-CLEAN]"
            } else {
                ""
            };
            ListItem::new(format!(
                "{}{} ({} files)",
                package.repo,
                badge,
                package.files.len()
            ))
        })
        .collect();
    let list_title = if app.filter.is_empty() {
        "Installed Packages".to_string()
    } else {
        format!("Filter: {}", app.filter)
    };
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(list_title))
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    frame.render_stateful_widget(list, panes[0], &mut app.list_state.clone());

    let file_lines: Vec<Line<'_>> = app
        .selected_package()
        .map(|package| {
            package
                .files
                .iter()
                .map(|path| {
                    let style = if ask_list_path(path) {
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    };
                    Line::from(Span::styled(path.clone(), style))
                })
                .collect()
        })
        .unwrap_or_else(|| vec![Line::from("No package selected")]);
    let right_title = app
        .selected_package()
        .map(|package| package.repo.as_str())
        .unwrap_or("Installed Files");
    let files = Paragraph::new(file_lines)
        .block(Block::default().borders(Borders::ALL).title(right_title))
        .wrap(Wrap { trim: false });
    frame.render_widget(files, panes[1]);

    let footer = Paragraph::new(
        "[i] Install  [u] Uninstall  [r] Reinstall  [a] Update all  [f] Check updates  [c] Clear cache  [b] Touch ID  [q]/Esc Quit  / Filter",
    )
    .style(Style::default().fg(Color::Gray))
    .block(Block::default().borders(Borders::ALL).title(app.status.as_str()));
    frame.render_widget(footer, chunks[2]);

    if let Some(modal) = app.modal {
        draw_modal(frame, app, modal);
    }
}

fn draw_modal(frame: &mut Frame<'_>, app: &App, modal: Modal) {
    let area = centered_rect(62, 28, frame.area());
    let block = Block::default()
        .borders(Borders::ALL)
        .style(Style::default().bg(Color::Black));
    frame.render_widget(block, area);
    let inner = Rect {
        x: area.x + 2,
        y: area.y + 1,
        width: area.width.saturating_sub(4),
        height: area.height.saturating_sub(2),
    };
    match modal {
        Modal::Install => {
            let lines = vec![
                Line::from("Install package"),
                Line::from(""),
                Line::from(format!("user/repo: {}", app.install_input)),
                Line::from(format!(
                    "noclean: {}  (Tab toggles)",
                    if app.noclean { "ON" } else { "OFF" }
                )),
                Line::from("Enter: install  Esc: cancel"),
            ];
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        }
        Modal::Uninstall => {
            let repo = app
                .selected_package()
                .map(|package| package.repo.as_str())
                .unwrap_or("");
            let lines = vec![
                Line::from("Uninstall package"),
                Line::from(""),
                Line::from(format!("Remove {repo}?")),
                Line::from("Enter: confirm  Esc: cancel"),
            ];
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        }
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

fn elevated_args(action: &str, repo: Option<&str>, noclean: bool) -> Vec<OsString> {
    let mut args = vec![OsString::from(action)];
    if let Some(repo) = repo {
        args.push(OsString::from(repo));
    }
    if noclean {
        args.push(OsString::from("--noclean"));
    }
    args
}

fn run_elevated(
    guard: &mut TerminalGuard,
    action: &str,
    repo: Option<&str>,
    noclean: bool,
) -> Result<()> {
    guard.restore();
    privilege::elevate(&elevated_args(action, repo, noclean))
}

fn suspend_and_run(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    action: impl FnOnce() -> Result<()>,
) -> Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    let result = action();
    if let Err(error) = &result {
        eprintln!("ERROR: {error:#}");
    }
    print!("Press Enter to return to TUI...");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    enable_raw_mode()?;
    execute!(terminal.backend_mut(), EnterAlternateScreen)?;
    terminal.clear()?;
    result
}

fn execute_action(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    guard: &mut TerminalGuard,
    app: &mut App,
    action: &str,
    repo: Option<&str>,
    noclean: bool,
) -> Result<()> {
    if action == "-cfu" {
        return suspend_and_run(terminal, installer::check_for_updates);
    }
    if !privilege::is_root() {
        return run_elevated(guard, action, repo, noclean);
    }
    let result = match action {
        "-i" => suspend_and_run(terminal, || {
            installer::install_package(repo.context("Missing package")?, noclean)
        }),
        "-u" => suspend_and_run(terminal, || {
            installer::uninstall_package(repo.context("Missing package")?, false)?;
            Ok(())
        }),
        "-ua" => suspend_and_run(terminal, installer::update_all),
        "-cc" => suspend_and_run(terminal, installer::clear_cache),
        "-irb" => suspend_and_run(terminal, biometric::install_root_biometric),
        "-rrb" => suspend_and_run(terminal, biometric::remove_root_biometric),
        _ => anyhow::bail!("Unknown TUI action"),
    };
    if let Err(error) = &result {
        app.status = format!("Action failed: {error:#}");
    } else {
        app.status = "Action completed".to_string();
    }
    app.reload()?;
    result
}

pub fn run_tui() -> Result<()> {
    enable_raw_mode().context("Could not enable raw terminal mode")?;
    execute!(io::stdout(), EnterAlternateScreen)
        .context("Could not enter alternate terminal screen")?;
    let mut guard = TerminalGuard { active: true };
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend).context("Could not create terminal")?;
    terminal.hide_cursor()?;
    let mut app = App::new()?;

    loop {
        terminal.draw(|frame| draw(frame, &app))?;
        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            break;
        }

        if app.filter_mode {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => app.filter_mode = false,
                KeyCode::Backspace => {
                    app.filter.pop();
                    app.update_filter();
                }
                KeyCode::Char(ch) => {
                    app.filter.push(ch);
                    app.update_filter();
                }
                _ => {}
            }
            continue;
        }

        if let Some(modal) = app.modal {
            match modal {
                Modal::Install => match key.code {
                    KeyCode::Esc => app.modal = None,
                    KeyCode::Tab => app.noclean = !app.noclean,
                    KeyCode::Backspace => {
                        app.install_input.pop();
                    }
                    KeyCode::Char(ch) => app.install_input.push(ch),
                    KeyCode::Enter => {
                        let repo = app.install_input.trim().to_string();
                        let noclean = app.noclean;
                        app.modal = None;
                        app.install_input.clear();
                        if repo.is_empty() {
                            app.status = "Repository cannot be empty".to_string();
                        } else if let Err(error) = execute_action(
                            &mut terminal,
                            &mut guard,
                            &mut app,
                            "-i",
                            Some(&repo),
                            noclean,
                        ) {
                            app.status = format!("Install failed: {error:#}");
                        }
                    }
                    _ => {}
                },
                Modal::Uninstall => match key.code {
                    KeyCode::Esc => app.modal = None,
                    KeyCode::Enter => {
                        let repo = app
                            .selected_package()
                            .map(|package| package.repo.clone());
                        app.modal = None;
                        if let Some(repo) = repo {
                            if let Err(error) = execute_action(
                                &mut terminal,
                                &mut guard,
                                &mut app,
                                "-u",
                                Some(&repo),
                                false,
                            ) {
                                app.status = format!("Uninstall failed: {error:#}");
                            }
                        }
                    }
                    _ => {}
                },
            }
            continue;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => break,
            KeyCode::Char('/') => {
                app.filter_mode = true;
            }
            KeyCode::Up => app.move_selection(-1),
            KeyCode::Down => app.move_selection(1),
            KeyCode::Char('i') => {
                app.install_input.clear();
                app.noclean = false;
                app.modal = Some(Modal::Install);
            }
            KeyCode::Char('u') => {
                if app.selected_package().is_some() {
                    app.modal = Some(Modal::Uninstall);
                } else {
                    app.status = "No package selected".to_string();
                }
            }
            KeyCode::Char('r') => {
                if let Some(package) = app.selected_package().cloned() {
                    if let Err(error) = execute_action(
                        &mut terminal,
                        &mut guard,
                        &mut app,
                        "-i",
                        Some(&package.repo),
                        package.noclean,
                    ) {
                        app.status = format!("Reinstall failed: {error:#}");
                    }
                } else {
                    app.status = "No package selected".to_string();
                }
            }
            KeyCode::Char('a') => {
                if let Err(error) =
                    execute_action(&mut terminal, &mut guard, &mut app, "-ua", None, false)
                {
                    app.status = format!("Update all failed: {error:#}");
                }
            }
            KeyCode::Char('f') => {
                if let Err(error) =
                    execute_action(&mut terminal, &mut guard, &mut app, "-cfu", None, false)
                {
                    app.status = format!("Check for updates failed: {error:#}");
                }
            }
            KeyCode::Char('c') => {
                if let Err(error) =
                    execute_action(&mut terminal, &mut guard, &mut app, "-cc", None, false)
                {
                    app.status = format!("Clear cache failed: {error:#}");
                }
            }
            KeyCode::Char('b') => {
                let action = if app.touch_id_on { "-rrb" } else { "-irb" };
                if let Err(error) =
                    execute_action(&mut terminal, &mut guard, &mut app, action, None, false)
                {
                    app.status = format!("Touch ID toggle failed: {error:#}");
                }
            }
            _ => {}
        }
    }
    guard.restore();
    Ok(())
}
