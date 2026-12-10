//! HTML building blocks: the page layout, escaping, form fields, messages.

use axum::response::Html;

use crate::api::Problem;

const STYLE: &str = "
body{font-family:system-ui,sans-serif;max-width:60rem;margin:0 auto;padding:0 1rem 3rem;color:#222}
header{display:flex;flex-wrap:wrap;gap:.3rem 1rem;align-items:center;border-bottom:1px solid #ddd;padding:.8rem 0;margin-bottom:1rem}
header .brand{font-weight:bold;margin-right:1rem}
header .who{margin-left:auto;color:#555}
header form{display:inline;margin:0}
a{color:#0b5cad}
form.card,section.card{border:1px solid #ddd;border-radius:8px;padding:1rem 1.2rem;margin:1rem 0;max-width:32rem}
section.card.wide{max-width:none}
label{display:block;margin:.6rem 0 .2rem;font-weight:600}
input[type=text],input[type=email],input[type=password],select,textarea{width:100%;box-sizing:border-box;padding:.45rem;border:1px solid #bbb;border-radius:5px;font:inherit}
input[type=checkbox]{margin-right:.4rem}
.hint{color:#666;font-size:.9rem;margin:.2rem 0}
button{margin-top:.9rem;padding:.45rem 1rem;border:0;border-radius:5px;background:#0b5cad;color:#fff;font:inherit;cursor:pointer}
button.link{background:none;color:#0b5cad;padding:0;margin:0;text-decoration:underline}
button.danger{background:#b3261e}
.notice{background:#e7f4e8;border:1px solid #9cd3a1;padding:.7rem 1rem;border-radius:6px}
.problem{background:#fdecea;border:1px solid #f3aaa3;padding:.7rem 1rem;border-radius:6px}
.problem ul{margin:.4rem 0 0}
table{border-collapse:collapse;width:100%;margin:.5rem 0}
th,td{text-align:left;border-bottom:1px solid #eee;padding:.45rem .4rem;vertical-align:top}
td form{display:flex;flex-wrap:wrap;gap:.4rem;align-items:center;margin:0}
td form select,td form input{width:auto}
td form button{margin:0}
code,.code{font-family:ui-monospace,monospace;background:#f4f4f4;padding:.1rem .3rem;border-radius:3px}
pre{white-space:pre-wrap;background:#f8f8f8;padding:.8rem;border-radius:6px}
article{border:1px solid #ddd;border-radius:8px;padding:.8rem 1rem;margin:1rem 0}
details summary{cursor:pointer;color:#0b5cad}
";

/// A complete page.
pub(crate) fn document(title: &str, body: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8>\
         <meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>{} · mild-auth starter</title><style>{STYLE}</style></head><body>{body}</body></html>",
        esc(title)
    ))
}

/// Escapes text for HTML content and attribute values.
pub(crate) fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Escapes `text` and turns http(s) URLs into links.
pub(crate) fn linkify(text: &str) -> String {
    text.split_inclusive(char::is_whitespace)
        .map(|word| {
            let trimmed = word.trim_end();
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                let url = esc(trimmed);
                format!("<a href=\"{url}\">{url}</a>{}", esc(&word[trimmed.len()..]))
            } else {
                esc(word)
            }
        })
        .collect()
}

/// A success message.
pub(crate) fn notice(text: &str) -> String {
    format!("<p class=notice role=status>{}</p>", esc(text))
}

/// An error from a library route, with the invalid fields.
pub(crate) fn problem(problem: &Problem) -> String {
    let mut html = format!(
        "<div class=problem role=alert><strong>{}</strong>",
        esc(&problem.message)
    );
    if !problem.fields.is_empty() {
        html.push_str("<ul>");
        for (field, message) in &problem.fields {
            html.push_str(&format!(
                "<li><b>{}</b> {}</li>",
                esc(&field.replace('_', " ")),
                esc(message)
            ));
        }
        html.push_str("</ul>");
    }
    html.push_str("</div>");
    html
}

pub(crate) fn problem_opt(value: Option<&Problem>) -> String {
    value.map(problem).unwrap_or_default()
}

/// A labelled `<input>` (its id is its name).
pub(crate) fn input(label: &str, name: &str, kind: &str, value: &str, extra: &str) -> String {
    input_with_id(label, name, name, kind, value, extra)
}

/// A labelled `<input>` with its own id (for several forms on one page).
pub(crate) fn input_with_id(
    label: &str,
    id: &str,
    name: &str,
    kind: &str,
    value: &str,
    extra: &str,
) -> String {
    format!(
        "<label for={id}>{}</label><input id={id} name={name} type={kind} value=\"{}\" {extra}>",
        esc(label),
        esc(value)
    )
}

/// A hidden `<input>`.
pub(crate) fn hidden(name: &str, value: &str) -> String {
    format!("<input type=hidden name={name} value=\"{}\">", esc(value))
}

/// `<option>`s; `selected` is the chosen value.
pub(crate) fn options<'a>(
    items: impl IntoIterator<Item = (&'a str, &'a str)>,
    selected: Option<&str>,
) -> String {
    items
        .into_iter()
        .map(|(value, label)| {
            let mark = if Some(value) == selected {
                " selected"
            } else {
                ""
            };
            format!(
                "<option value=\"{}\"{mark}>{}</option>",
                esc(value),
                esc(label)
            )
        })
        .collect()
}
