//! Input rules shared by the routes.
//!
//! Passwords are checked, never changed: trimming or "cleaning" one would silently give the
//! user a different password. They are also never stored or put into SQL; only their Argon2id
//! hash is stored, and every query binds values as parameters (SeaORM / sqlx), so quotes,
//! semicolons or `--` in any field are plain data.

use std::borrow::Cow;

use validator::ValidationError;

/// Characters that count as "special": anything printable that is not a letter, digit or space,
/// e.g. `$ % ! @ # - _ . ' "`.
fn is_special(c: char) -> bool {
    !c.is_alphanumeric() && !c.is_whitespace() && !c.is_control()
}

fn error(code: &'static str, message: impl Into<Cow<'static, str>>) -> ValidationError {
    ValidationError::new(code).with_message(message.into())
}

/// At least one uppercase letter, one lowercase letter, one number and one special character,
/// and no control characters (line breaks, tabs, NUL, ...). Length is checked separately.
pub fn password_strength(password: &str) -> Result<(), ValidationError> {
    if password.chars().any(char::is_control) {
        return Err(error(
            "invalid_characters",
            "must not contain control characters such as line breaks or tabs",
        ));
    }
    let missing: Vec<&str> = [
        (
            password.chars().any(char::is_uppercase),
            "an uppercase letter",
        ),
        (
            password.chars().any(char::is_lowercase),
            "a lowercase letter",
        ),
        (password.chars().any(char::is_numeric), "a number"),
        (
            password.chars().any(is_special),
            "a special character such as $ or %",
        ),
    ]
    .into_iter()
    .filter_map(|(present, what)| (!present).then_some(what))
    .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(error(
            "too_weak",
            format!("must contain {}", missing.join(", ")),
        ))
    }
}

/// No control characters (line breaks, tabs, NUL, ...), e.g. for names shown in emails and UIs.
pub fn no_control_characters(value: &str) -> Result<(), ValidationError> {
    if value.chars().any(char::is_control) {
        Err(error(
            "invalid_characters",
            "must not contain control characters such as line breaks or tabs",
        ))
    } else {
        Ok(())
    }
}

/// An organization slug: 3 to 64 characters, lowercase letters, digits and `-`, starting and
/// ending with a letter or digit.
pub fn slug(value: &str) -> Result<(), ValidationError> {
    let ok_char = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let valid = (3..=64).contains(&value.len())
        && value.chars().all(|c| ok_char(c) || c == '-')
        && value.starts_with(ok_char)
        && value.ends_with(ok_char);
    if valid {
        Ok(())
    } else {
        Err(error(
            "invalid_slug",
            "must be 3 to 64 lowercase letters, digits or '-', starting and ending with a letter or digit",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(result: Result<(), ValidationError>) -> Option<String> {
        result.err().map(|e| e.code.into_owned())
    }

    #[test]
    fn strong_passwords_pass() {
        for password in [
            "Hunter2$",
            "Correct-Horse-9",
            "pässWörd1%",
            "Tr0ub4dor&3",
            "A1 b2 C3 !",
        ] {
            assert_eq!(code(password_strength(password)), None, "{password}");
        }
    }

    #[test]
    fn each_missing_class_is_reported() {
        let message = |p: &str| {
            password_strength(p)
                .unwrap_err()
                .message
                .unwrap()
                .into_owned()
        };
        assert_eq!(message("hunter2$"), "must contain an uppercase letter");
        assert_eq!(message("HUNTER2$"), "must contain a lowercase letter");
        assert_eq!(message("Hunter$$"), "must contain a number");
        assert_eq!(
            message("Hunter22"),
            "must contain a special character such as $ or %"
        );
        assert_eq!(
            message("hunter"),
            "must contain an uppercase letter, a number, a special character such as $ or %"
        );
        assert_eq!(code(password_strength("hunter")), Some("too_weak".into()));
    }

    #[test]
    fn spaces_do_not_count_as_special() {
        assert_eq!(
            code(password_strength("Hunter 22")),
            Some("too_weak".into())
        );
    }

    #[test]
    fn sql_looking_passwords_are_just_passwords() {
        assert_eq!(code(password_strength("P4ss' OR '1'='1")), None);
        assert_eq!(
            code(password_strength("x'); DROP TABLE auth_users;--A1")),
            None
        );
    }

    #[test]
    fn slugs() {
        for ok in ["acme", "acme-2", "a1b", "head-office-jakarta"] {
            assert_eq!(code(slug(ok)), None, "{ok}");
        }
        for bad in [
            "ab",
            "Acme",
            "-acme",
            "acme-",
            "ac me",
            "acme_1",
            "acmé",
            &"a".repeat(65),
        ] {
            assert_eq!(code(slug(bad)), Some("invalid_slug".into()), "{bad}");
        }
    }

    #[test]
    fn control_characters_are_rejected() {
        for value in ["Hunter2$\n", "Hun\tter2$", "Hunter2$\0"] {
            assert_eq!(
                code(password_strength(value)),
                Some("invalid_characters".into())
            );
            assert_eq!(
                code(no_control_characters(value)),
                Some("invalid_characters".into())
            );
        }
        assert_eq!(code(no_control_characters("Zoë O'Brien")), None);
    }
}
