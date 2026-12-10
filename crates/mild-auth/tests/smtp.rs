//! SmtpMailer against a tiny fake SMTP server (Mailpit speaks the same protocol).

use std::sync::{Arc, Mutex};

use mild_auth::mailer::{AuthMailer, SmtpMailer};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// Accepts SMTP sessions and records each message's DATA section.
async fn fake_smtp_server() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let store = received.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let store = store.clone();
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                write.write_all(b"220 fake ESMTP\r\n").await.unwrap();
                while let Ok(Some(line)) = lines.next_line().await {
                    let upper = line.to_ascii_uppercase();
                    let reply: &[u8] = if upper.starts_with("EHLO") {
                        b"250-fake\r\n250 8BITMIME\r\n"
                    } else if upper.starts_with("DATA") {
                        write.write_all(b"354 go ahead\r\n").await.unwrap();
                        let mut data = String::new();
                        while let Ok(Some(line)) = lines.next_line().await {
                            if line == "." {
                                break;
                            }
                            data.push_str(&line);
                            data.push('\n');
                        }
                        store.lock().unwrap().push(data);
                        b"250 queued\r\n"
                    } else if upper.starts_with("QUIT") {
                        write.write_all(b"221 bye\r\n").await.unwrap();
                        return;
                    } else {
                        b"250 ok\r\n"
                    };
                    write.write_all(reply).await.unwrap();
                }
            });
        }
    });
    (port, received)
}

#[tokio::test]
async fn sends_plain_text_mail_over_smtp() {
    let (port, received) = fake_smtp_server().await;
    let mailer = SmtpMailer::new(
        &format!("smtp://127.0.0.1:{port}"),
        "Auth <auth@example.com>",
    )
    .unwrap();
    mailer
        .send(
            "alice@example.com",
            "Your sign-in code",
            "Your code is:\n\n    123456\n",
        )
        .await
        .unwrap();

    let messages = received.lock().unwrap().clone();
    assert_eq!(messages.len(), 1);
    let message = &messages[0];
    assert!(
        message.contains("From: Auth <auth@example.com>"),
        "{message}"
    );
    assert!(message.contains("To: alice@example.com"), "{message}");
    assert!(message.contains("Subject: Your sign-in code"), "{message}");
    assert!(message.contains("Content-Type: text/plain"), "{message}");
    assert!(message.contains("123456"), "{message}");
}

#[tokio::test]
async fn refuses_bad_addresses_and_header_injection() {
    let (port, received) = fake_smtp_server().await;
    let mailer = SmtpMailer::new(&format!("smtp://127.0.0.1:{port}"), "auth@example.com").unwrap();
    assert!(mailer.send("not an address", "hi", "body").await.is_err());
    assert!(
        mailer
            .send("a@example.com\r\nBcc: x@evil.test", "hi", "body")
            .await
            .is_err()
    );
    // A line break in the subject is encoded, never a new header.
    mailer
        .send("a@example.com", "hi\r\nBcc: x@evil.test", "body")
        .await
        .unwrap();
    let messages = received.lock().unwrap().clone();
    assert_eq!(messages.len(), 1);
    assert!(
        !messages[0].lines().any(|l| l.starts_with("Bcc:")),
        "{}",
        messages[0]
    );
    assert!(SmtpMailer::new("not a url", "auth@example.com").is_err());
    assert!(SmtpMailer::new("smtp://127.0.0.1:1025", "not an address").is_err());
}
