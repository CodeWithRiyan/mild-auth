//! `/mail`: the mails the `FileMailer` wrote, newest first (development only: in production
//! mail goes to the users' inboxes).

use std::path::{Path, PathBuf};

use axum::extract::State;
use axum::response::{IntoResponse, Response};

use super::{Viewer, layout};
use crate::AppState;
use crate::html::{esc, linkify};

pub(crate) async fn mail(State(state): State<AppState>, viewer: Viewer) -> Response {
    let mut files: Vec<PathBuf> = std::fs::read_dir(&state.mail_dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|e| e == "eml"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files.reverse();
    let mut content = format!(
        "<p>The <code>FileMailer</code> writes each mail to <code>{}</code>. Newest first; \
         reload for new mail.</p>",
        esc(&state.mail_dir.display().to_string())
    );
    if files.is_empty() {
        content.push_str("<p>No mail yet.</p>");
    }
    for file in files.iter().take(30) {
        content.push_str(&render(file));
    }
    layout(&viewer, "Mail", &content).into_response()
}

fn render(file: &Path) -> String {
    let raw = std::fs::read_to_string(file).unwrap_or_default();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let header = |name: &str| {
        head.split("\r\n")
            .find_map(|line| line.strip_prefix(&format!("{name}: ")))
            .unwrap_or_default()
            .to_owned()
    };
    format!(
        "<article><b>{}</b><br><span class=hint>To {} · {}</span><pre>{}</pre></article>",
        esc(&header("Subject")),
        esc(&header("To")),
        esc(&header("Date")),
        linkify(&body.replace("\r\n", "\n")),
    )
}
