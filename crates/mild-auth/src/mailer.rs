//! Outgoing mail. mild-auth owns the [`AuthMailer`] trait and ships only [`FileMailer`];
//! the application plugs in its real mailer (SMTP, an email API, ...) by implementing the trait.
//!
//! ```
//! use mild_auth::mailer::{AuthMailer, MailError};
//!
//! struct LogMailer;
//!
//! impl AuthMailer for LogMailer {
//!     async fn send(&self, to: &str, subject: &str, _body: &str) -> Result<(), MailError> {
//!         println!("mail to {to}: {subject}");
//!         Ok(())
//!     }
//! }
//! ```

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

/// Error returned by a mailer; any error type converts into it with `?` or `.into()`.
pub type MailError = Box<dyn std::error::Error + Send + Sync>;

/// Sends a plain-text email. Implement it with `async fn send(...)`.
pub trait AuthMailer: Send + Sync + 'static {
    /// Sends `body` (plain text, `\n` line endings) to `to` with `subject`.
    fn send(
        &self,
        to: &str,
        subject: &str,
        body: &str,
    ) -> impl Future<Output = Result<(), MailError>> + Send;
}

impl<M: AuthMailer> AuthMailer for Arc<M> {
    fn send(
        &self,
        to: &str,
        subject: &str,
        body: &str,
    ) -> impl Future<Output = Result<(), MailError>> + Send {
        (**self).send(to, subject, body)
    }
}

/// Object-safe form of [`AuthMailer`], so [`Auth`](crate::Auth) can hold any mailer.
pub(crate) trait DynMailer: Send + Sync {
    fn send_boxed<'a>(
        &'a self,
        to: &'a str,
        subject: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), MailError>> + Send + 'a>>;
}

impl<M: AuthMailer> DynMailer for M {
    fn send_boxed<'a>(
        &'a self,
        to: &'a str,
        subject: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), MailError>> + Send + 'a>> {
        Box::pin(self.send(to, subject, body))
    }
}

/// Writes every mail as an RFC 5322 `.eml` file into a folder instead of sending it.
///
/// For development and tests: open the files with any mail client, or read them in a test.
/// Files are named `<UTC timestamp>-<id>.eml`, so they sort in sending order.
#[derive(Debug, Clone)]
pub struct FileMailer {
    dir: PathBuf,
    from: String,
}

impl FileMailer {
    /// Writes mails into `dir` (created when the first mail is written),
    /// from `mild-auth@localhost`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            from: "mild-auth@localhost".to_owned(),
        }
    }

    /// Sets the `From:` address.
    pub fn with_from(mut self, from: impl Into<String>) -> Self {
        self.from = from.into();
        self
    }

    /// The folder the `.eml` files are written to.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The full message: headers, a blank line and the body, with CRLF line endings.
    fn message(&self, to: &str, subject: &str, body: &str, id: &str) -> Result<String, MailError> {
        for (name, value) in [
            ("From", self.from.as_str()),
            ("To", to),
            ("Subject", subject),
        ] {
            if value.contains(['\r', '\n']) {
                return Err(format!("{name} header must not contain line breaks").into());
            }
        }
        let subject = if subject.is_ascii() {
            subject.to_owned()
        } else {
            // RFC 2047 encoded word for non-ASCII subjects.
            format!("=?UTF-8?B?{}?=", BASE64.encode(subject))
        };
        let date = chrono::Utc::now().to_rfc2822();
        let body = body.replace("\r\n", "\n").replace('\n', "\r\n");
        Ok(format!(
            "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {date}\r\n\
             Message-ID: <{id}@mild-auth.localhost>\r\nMIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\
             \r\n{body}\r\n",
            from = self.from,
        ))
    }
}

impl AuthMailer for FileMailer {
    async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), MailError> {
        let id = uuid::Uuid::now_v7().simple().to_string();
        let message = self.message(to, subject, body, &id)?;
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%.6fZ");
        tokio::fs::create_dir_all(&self.dir).await?;
        // Write under a temporary name and rename, so readers never see half a mail.
        let tmp = self.dir.join(format!(".{stamp}-{id}.eml.tmp"));
        let path = self.dir.join(format!("{stamp}-{id}.eml"));
        tokio::fs::write(&tmp, message).await?;
        tokio::fs::rename(&tmp, &path).await?;
        Ok(())
    }
}

/// Sends mail over SMTP (with `lettre`), e.g. to [Mailpit](https://mailpit.axllent.org) on a
/// test or demo server, or to a real mail server in production.
///
/// ```no_run
/// # fn main() -> Result<(), mild_auth::mailer::MailError> {
/// // Mailpit on its default SMTP port, no TLS:
/// let mailer = mild_auth::mailer::SmtpMailer::new("smtp://127.0.0.1:1025", "auth@example.com")?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct SmtpMailer {
    transport: lettre::AsyncSmtpTransport<lettre::Tokio1Executor>,
    from: lettre::message::Mailbox,
}

impl std::fmt::Debug for SmtpMailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpMailer")
            .field("from", &self.from.to_string())
            .finish_non_exhaustive()
    }
}

impl SmtpMailer {
    /// `url` is `smtp://host:port` (plain, as for Mailpit), `smtp://host:587?tls=required`
    /// (STARTTLS) or `smtps://host:465` (TLS), optionally with `user:password@`.
    /// `from` is the sender address.
    pub fn new(url: &str, from: &str) -> Result<Self, MailError> {
        let transport =
            lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::from_url(url)?.build();
        Ok(Self {
            transport,
            from: from.parse()?,
        })
    }

    /// From `MILD_SMTP_URL` and `MILD_MAIL_FROM` (default `mild-auth@localhost`); `None` when
    /// `MILD_SMTP_URL` is not set.
    pub fn from_env() -> Result<Option<Self>, MailError> {
        let Some(url) = std::env::var("MILD_SMTP_URL")
            .ok()
            .filter(|u| !u.trim().is_empty())
        else {
            return Ok(None);
        };
        let from =
            std::env::var("MILD_MAIL_FROM").unwrap_or_else(|_| "mild-auth@localhost".to_owned());
        Self::new(url.trim(), &from).map(Some)
    }
}

impl AuthMailer for SmtpMailer {
    async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), MailError> {
        use lettre::AsyncTransport;
        // The builder refuses line breaks in headers, so `to` and `subject` cannot inject headers.
        let message = lettre::Message::builder()
            .from(self.from.clone())
            .to(to.parse()?)
            .subject(subject)
            .header(lettre::message::header::ContentType::TEXT_PLAIN)
            .body(body.to_owned())?;
        self.transport.send(message).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tmp")
            .join(format!("mailer-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn eml_files(dir: &Path) -> Vec<PathBuf> {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        files.sort();
        files
    }

    #[tokio::test]
    async fn writes_one_eml_file_per_mail() {
        let dir = scratch("writes");
        let mailer = FileMailer::new(&dir).with_from("auth@example.com");
        mailer
            .send("a@example.com", "First", "line 1\nline 2")
            .await
            .unwrap();
        mailer
            .send("b@example.com", "Grüße", "second")
            .await
            .unwrap();

        let files = eml_files(&dir);
        assert_eq!(files.len(), 2, "{files:?}");
        assert!(files.iter().all(|f| f.extension().unwrap() == "eml"));

        let first = std::fs::read_to_string(&files[0]).unwrap();
        assert!(
            first.starts_with("From: auth@example.com\r\nTo: a@example.com\r\nSubject: First\r\n")
        );
        assert!(first.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"));
        assert!(first.ends_with("\r\n\r\nline 1\r\nline 2\r\n"), "{first:?}");

        let second = std::fs::read_to_string(&files[1]).unwrap();
        assert!(
            second.contains("Subject: =?UTF-8?B?R3LDvMOfZQ==?=\r\n"),
            "{second}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rejects_header_injection() {
        let dir = scratch("injection");
        let mailer = FileMailer::new(&dir);
        assert!(
            mailer
                .send("a@example.com\r\nBcc: x@evil.test", "hi", "body")
                .await
                .is_err()
        );
        assert!(
            mailer
                .send("a@example.com", "hi\nBcc: x@evil.test", "body")
                .await
                .is_err()
        );
        assert!(!dir.exists(), "nothing should be written");
    }

    #[tokio::test]
    async fn works_through_arc_and_dyn() {
        let dir = scratch("dyn");
        let mailer: Arc<dyn DynMailer> = Arc::new(Arc::new(FileMailer::new(&dir)));
        mailer
            .send_boxed("a@example.com", "hi", "body")
            .await
            .unwrap();
        assert_eq!(eml_files(&dir).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
